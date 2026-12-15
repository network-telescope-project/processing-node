import logging
import os
import signal
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import schedule
from dotenv import load_dotenv

load_dotenv(dotenv_path=Path(__file__).parent.parent / ".env")

from prometheus_client import start_http_server as _start_metrics_server
from src.health import alerts
from src.parser.pcap_parser import ParseStats, PcapParser, PcapParseError
from src.enricher.metadata.metadata_enricher import MetadataEnricher
from src.lifecycle.data_lifecycle_manager import (
    HELD_FILES,
    DataLifecycleManager,
    INSERT_BATCH_SIZE,
    PCAP_ARCHIVE_DIR,
    PCAP_QUARANTINE_DIR,
    file_sha256,
)
from src.registry.branches import MAX_BYTES as MANIFEST_MAX_BYTES, ManifestError, parse_manifest
from src.registry.sensor_registry import LOCAL_SENSOR_ID, SENSOR_ID, RegistryError, SensorNotReady, SensorRegistry
from src.health.health_monitoring_manager import HealthMonitoringManager
from src.health.ingest_watchdog import IngestWatchdog
from src.db import ensure_schema, get_client
from src.payloads.messages import MessageBuilder
from src.payloads.store import PayloadStore
from src.enricher.ti.lists.updater import TI_DIR, TI_ENABLED, TiUpdater, sync_catalog
from src.responder.event_log import LOG_FILE as RESPONDER_LOG, EventLogError, EventLogStore, LogStats, read_chunks

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("main")

PCAP_INBOX_DIR = Path(os.environ.get("PCAP_INBOX_DIR", "/var/lib/network-telescope/data/queue"))
POLL_INTERVAL_SECONDS = int(os.environ.get("POLL_INTERVAL_SECONDS", "10"))
READY_AGE_SECONDS = int(os.environ.get("READY_AGE_SECONDS", "5"))
PROMETHEUS_TARGETS_FILE = os.environ.get("PROMETHEUS_TARGETS_FILE", "")

conditions = alerts.Conditions("main")
failed_files: list[str] = []


def sensor_of(filepath: Path) -> str | None:
    """The sensor a file in the inbox came from: the subdirectory it was delivered to. A file directly in the inbox
    is the single-node local setup's. None for anything deeper or oddly named."""
    try:
        parts = filepath.relative_to(PCAP_INBOX_DIR).parts
    except ValueError:
        return LOCAL_SENSOR_ID      # listed by the local file detector from outside the inbox
    if len(parts) == 1:
        return LOCAL_SENSOR_ID
    if len(parts) == 2 and SENSOR_ID.match(parts[0]):
        return parts[0]
    return None


def check_volume(filepath: Path, sensor_id: str, stats: ParseStats, inserted: int, lifecycle: DataLifecycleManager) -> None:
    try:
        lifecycle.check_volume(filepath, sensor_id, stats, inserted)
    except Exception as e:
        logger.warning(f"Could not compare the traffic volume of {filepath.name}: {e}")


def process_pcap_file(
    filepath: Path,
    sensor_id: str,
    parser: PcapParser,
    enricher: MetadataEnricher,
    lifecycle: DataLifecycleManager,
    registry: SensorRegistry,
    payload_store: PayloadStore,
) -> bool:
    """Ingest one file of a sensor. Returns True if the file was held in the inbox (sensor not ready)."""
    try:
        try:
            darknet = registry.darknet_for(sensor_id, datetime.fromtimestamp(filepath.stat().st_mtime, timezone.utc))
        except SensorNotReady as e:
            lifecycle.report_held(sensor_id, str(e))
            return True
        logger.info(f"Processing: {sensor_id}/{filepath.name}")

        sha256 = file_sha256(filepath)

        try:
            already_done = lifecycle.already_ingested(sha256)
        except Exception as e:
            logger.warning(f"Could not check the ingest log for {filepath.name}: {e}")
            already_done = False
        if already_done:
            logger.info(f"{filepath.name} is already in the ingest log, archiving without ingesting it again.")
            lifecycle.archive_pcap(filepath, sensor_id)
            return False

        lifecycle.remove_partial_rows(sensor_id, filepath.name)
        payload_store.remove_partial_rows(sensor_id, filepath.name)
        stats = ParseStats()
        inserted = payloads = 0
        try:
            for chunk in parser.parse_chunks(filepath, stats, INSERT_BATCH_SIZE, darknet):
                new_sources = lifecycle.unknown_sources({p.src_ip for p in chunk.packets})
                lifecycle.save_sources(enricher.enrich_sources(new_sources))
                payloads += payload_store.save(chunk.payloads, sensor_id, filepath.name)
                inserted += lifecycle.save_batch(chunk.packets, sensor_id, filepath.name)
        except PcapParseError as e:
            # chunks of the unreadable file that were already stored
            lifecycle.remove_partial_rows(sensor_id, filepath.name)
            payload_store.remove_partial_rows(sensor_id, filepath.name)
            lifecycle.quarantine_pcap(filepath, sensor_id, str(e), sha256)
            return False

        if not inserted:
            logger.info(f"No packets for the darknet in {sensor_id}/{filepath.name} ({stats.frames} frames), archiving.")
            lifecycle.log_file(filepath, sensor_id, sha256, "empty", stats)
            check_volume(filepath, sensor_id, stats, 0, lifecycle)
            lifecycle.archive_pcap(filepath, sensor_id)
            return False

        lifecycle.log_file(filepath, sensor_id, sha256, "ingested", stats, inserted)
        check_volume(filepath, sensor_id, stats, inserted, lifecycle)
        lifecycle.archive_pcap(filepath, sensor_id)
        logger.info(
            f"Done: {sensor_id}/{filepath.name} - {inserted} packets ingested, {payloads} with their payload "
            f"({stats.frames} frames, {stats.non_ip} not IPv4, {stats.non_tcp} not TCP, "
            f"{stats.out_of_scope} outside the darknet, {stats.malformed} malformed)."
        )
    except Exception as e:
        logger.exception(f"Failed to process {sensor_id}/{filepath.name}: {e}")
        failed_files.append(f"{sensor_id}/{filepath.name}: {str(e)[:200]}")
    return False


def process_branch_manifest(filepath: Path, lifecycle: DataLifecycleManager, registry: SensorRegistry) -> bool:
    """Load the branch assignment a capturing node delivered (branches_<hash>.tsv) into mgmt.ip_branches.
    Returns True if the file was held in the inbox (sensor not ready)."""
    sensor_id = filepath.parent.name
    try:
        written_at = datetime.fromtimestamp(filepath.stat().st_mtime, timezone.utc)
        try:
            darknet = registry.darknet_for(sensor_id, written_at)
        except SensorNotReady as e:
            lifecycle.report_held(sensor_id, str(e))
            return True

        sha256 = file_sha256(filepath)
        try:
            if filepath.stat().st_size > MANIFEST_MAX_BYTES:
                raise ManifestError(f"larger than {MANIFEST_MAX_BYTES} bytes")
            manifest = parse_manifest(filepath.read_text(encoding="ascii"))
            changed = registry.import_branches(sensor_id, manifest, sha256, written_at, darknet)
        except (ManifestError, RegistryError, UnicodeDecodeError) as e:
            lifecycle.quarantine_pcap(filepath, sensor_id, f"branch assignment rejected: {e}", sha256)
            return False

        if changed:
            split = ", ".join(f"{n} {branch}" for branch, n in manifest.counts().items())
            alerts.send(
                f"{sensor_id}: NEW BRANCH ASSIGNMENT in force from {written_at:%Y-%m-%d %H:%M:%S} UTC: "
                f"{split} (seed {manifest.seed or '-'}, {filepath.name})",
                logging.INFO,
            )
        lifecycle.archive_pcap(filepath, sensor_id)
    except Exception as e:
        logger.exception(f"Failed to process {sensor_id}/{filepath.name}: {e}")
        failed_files.append(f"{sensor_id}/{filepath.name}: {str(e)[:200]}")
    return False


def process_responder_log(
    filepath: Path, sensor_id: str, store: EventLogStore, lifecycle: DataLifecycleManager, registry: SensorRegistry
) -> bool:
    """Load one event log of the responder (responder_*.tsv) into telescope.responder_events.
    Returns True if the file was held in the inbox (sensor not ready)."""
    try:
        try:
            darknet = registry.darknet_for(sensor_id, datetime.fromtimestamp(filepath.stat().st_mtime, timezone.utc))
        except SensorNotReady as e:
            lifecycle.report_held(sensor_id, str(e))
            return True
        sha256 = file_sha256(filepath)
        if store.already_ingested(sha256):
            logger.info(f"{filepath.name} is already in the responder ingest log, archiving without loading it again.")
            lifecycle.archive_pcap(filepath, sensor_id)
            return False

        store.remove_partial_rows(sensor_id, filepath.name)
        stats = LogStats()
        try:
            for chunk in read_chunks(filepath, darknet, stats, INSERT_BATCH_SIZE):
                stats.inserted += store.save(chunk, sensor_id, filepath.name)
        except (EventLogError, UnicodeDecodeError) as e:
            store.remove_partial_rows(sensor_id, filepath.name)
            lifecycle.quarantine_pcap(filepath, sensor_id, str(e), sha256)
            return False

        message = "; ".join(stats.first_errors or [])
        store.log_file(filepath, sensor_id, sha256, "ingested", stats, message)
        if stats.malformed or stats.out_of_scope:
            alerts.send(
                f"{sensor_id}: RESPONDER LOG {filepath.name}: {stats.malformed} unreadable line(s), {stats.out_of_scope} "
                f"for addresses outside the sensor's darknet, skipped ({stats.inserted} loaded). {message}",
                logging.WARNING,
            )
        lifecycle.archive_pcap(filepath, sensor_id)
        logger.info(f"Done: {sensor_id}/{filepath.name} - {stats.inserted} responder events loaded ({stats.lines} lines).")
    except Exception as e:
        logger.exception(f"Failed to process {sensor_id}/{filepath.name}: {e}")
        failed_files.append(f"{sensor_id}/{filepath.name}: {str(e)[:200]}")
    return False


def run_jobs() -> None:
    try:
        schedule.run_pending()
    except Exception as e:
        logger.exception(f"A scheduled job failed: {e}")


def scan_inbox(
    parser: PcapParser,
    enricher: MetadataEnricher,
    lifecycle: DataLifecycleManager,
    registry: SensorRegistry,
    responder_store: EventLogStore,
    payload_store: PayloadStore,
) -> None:
    candidates: set[Path] = set()

    # Explicit ready-list written by file_detector.sh (local Docker mode)
    ready_list_path = PCAP_INBOX_DIR / ".ready_files"
    if ready_list_path.exists():
        try:
            lines = ready_list_path.read_text().splitlines()
            ready_list_path.unlink()
            for line in lines:
                p = Path(line.strip())
                if p.exists() and p.suffix == ".pcap":
                    candidates.add(p)
        except OSError:
            pass

    # Any .pcap not modified in the last READY_AGE_SECONDS: directly in the inbox (local setup) or in a sensor's
    # subdirectory; anywhere deeper is found too, so that a mistyped delivery directory is reported, not ignored
    now = time.time()
    for pcap in PCAP_INBOX_DIR.rglob("*.pcap"):
        if (now - pcap.stat().st_mtime) > READY_AGE_SECONDS:
            candidates.add(pcap)

    held = 0
    failed_files.clear()
    # Branch assignments of the sensors, before their packets
    for manifest in sorted(PCAP_INBOX_DIR.glob("*/branches_*.tsv")):
        if SENSOR_ID.match(manifest.parent.name) and (now - manifest.stat().st_mtime) > READY_AGE_SECONDS:
            held += process_branch_manifest(manifest, lifecycle, registry)

    # The responder's event logs (directly in the inbox)
    for log in sorted([*PCAP_INBOX_DIR.glob("responder_*.tsv"), *PCAP_INBOX_DIR.glob("*/responder_*.tsv")]):
        sensor_id = sensor_of(log)
        if sensor_id is None or not RESPONDER_LOG.match(log.name) or (now - log.stat().st_mtime) <= READY_AGE_SECONDS:
            continue
        run_jobs()
        held += process_responder_log(log, sensor_id, responder_store, lifecycle, registry)

    for filepath in sorted(candidates):
        run_jobs()
        sensor_id = sensor_of(filepath)
        if sensor_id is None:
            lifecycle.report_held(str(filepath.parent), f"{filepath} is neither directly in the inbox nor in a sensor sub-directory")
            held += 1
            continue
        held += process_pcap_file(filepath, sensor_id, parser, enricher, lifecycle, registry, payload_store)
    HELD_FILES.set(held)
    conditions.update(
        ("ingest",),
        f"INGEST FAILS for {len(failed_files)} file(s), they stay in the inbox: {failed_files[0]}" if failed_files else None,
        "ingest works again", after=6, level=logging.ERROR,
    )

    # Files are removed from quarantine by hand once looked at
    lifecycle.update_quarantine_gauge()


def sync_prometheus_targets(registry: SensorRegistry) -> None:
    if not PROMETHEUS_TARGETS_FILE:
        return
    try:
        if registry.write_prometheus_targets(Path(PROMETHEUS_TARGETS_FILE)):
            logger.info(f"Prometheus targets updated: {PROMETHEUS_TARGETS_FILE}")
    except Exception as e:
        logger.warning(f"Could not update the Prometheus targets: {e}")


def main() -> None:
    logger.info("=== Network Telescope - Processing Node Starting ===")
    PCAP_INBOX_DIR.mkdir(parents=True, exist_ok=True)

    metrics_port = int(os.environ.get("METRICS_PORT", "8000"))
    _start_metrics_server(metrics_port)
    logger.info(f"Prometheus metrics available on :{metrics_port}/metrics")

    db = get_client()
    ensure_schema(db)
    registry = SensorRegistry(db)
    if not registry.darknet_for(LOCAL_SENSOR_ID, datetime.now(tz=timezone.utc)):
        logger.warning("DARKNET_NETS is empty - files directly in the inbox are not filtered on the destination (local mode only)")
    parser = PcapParser()
    enricher = MetadataEnricher()
    lifecycle = DataLifecycleManager(db)
    responder_store = EventLogStore(db)
    payload_store = PayloadStore(db)
    if payload_store.enabled:
        kept = f"{payload_store.max_age_days} days" if payload_store.max_age_days > 0 else "without a time limit"
        logger.info(f"Payload storage is on, payloads are kept {kept}")
    else:
        logger.warning("PAYLOAD_STORE is off: packet payloads are not stored, only their length")
    try:
        payload_store.apply_retention()
    except Exception as e:
        logger.error(f"Could not set the payload retention (PAYLOAD_MAX_AGE_DAYS): {e}")
    messages = MessageBuilder(db, registry) if payload_store.enabled else None
    health_mgr = HealthMonitoringManager(db, registry)
    ti = TiUpdater(db) if TI_ENABLED else None
    if ti is not None:
        logger.info(f"TI lists are on ({TI_DIR})")
        try:
            sync_catalog(db)
        except Exception as e:
            logger.error(f"Could not store the TI catalog: {e}")
    else:
        logger.warning("TI_ENABLED is off: the TI lists are not downloaded")

    lifecycle.ensure_dirs(PCAP_INBOX_DIR)
    lifecycle.maintain_archive()

    watchdog = IngestWatchdog(PCAP_INBOX_DIR, PCAP_ARCHIVE_DIR, PCAP_QUARANTINE_DIR, registry)
    watchdog.run()
    sync_prometheus_targets(registry)

    schedule.every(5).minutes.do(health_mgr.run)
    schedule.every(5).minutes.do(watchdog.run)
    schedule.every(5).minutes.do(sync_prometheus_targets, registry)
    schedule.every(5).minutes.do(alerts.heartbeat)
    schedule.every().hour.do(lifecycle.maintain_archive)
    if messages is not None:
        schedule.every().hour.do(messages.hourly)
    if ti is not None:
        schedule.every().hour.do(ti.hourly)
        try:
            ti.hourly()
        except Exception as e:
            logger.exception(f"TI lists: {e}")

    # Graceful shutdown
    shutdown = {"requested": False}
    def _handle_signal(sig, _frame):
        logger.info(f"Signal {sig} received, shutting down...")
        shutdown["requested"] = True
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    logger.info(f"Watching for .pcap files in: {PCAP_INBOX_DIR}")
    logger.info(f"Poll interval: {POLL_INTERVAL_SECONDS}s")

    while not shutdown["requested"]:
        try:
            scan_inbox(parser, enricher, lifecycle, registry, responder_store, payload_store)
        except Exception as e:
            logger.exception(f"Unexpected error in main loop: {e}")
        run_jobs()
        time.sleep(POLL_INTERVAL_SECONDS)

    alerts.flush()
    logger.info("Processing node stopped.")


if __name__ == "__main__":
    main()
