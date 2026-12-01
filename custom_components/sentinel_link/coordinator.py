"""DataUpdateCoordinator for Sentinel Link.

Polls:
  - Each enabled script's status command (via executor to avoid blocking the loop)
  - psutil metrics: CPU, RAM, HDD mounts

After each successful update the cloud client receives the fresh metrics.
"""
from __future__ import annotations

import json
import logging
import re
import time
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import psutil

from homeassistant.components import mqtt
from homeassistant.core import HomeAssistant
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .const import (
    CONF_COMMAND,
    CONF_DISK_MOUNTS,
    CONF_ENABLED,
    CONF_GEOIP_LOOKUP,
    CONF_OFF_ARG,
    CONF_ON_ARG,
    CONF_PARSE_RULE,
    CONF_POLL_INTERVAL,
    CONF_SCRIPT_ID,
    CONF_SCRIPTS,
    CONF_STATUS_ARG,
    CONF_SYSTEM_METRICS,
    DATA_CLOUD_CLIENT,
    DEFAULT_DISK_MOUNTS,
    DEFAULT_GEOIP_LOOKUP,
    DEFAULT_POLL_INTERVAL,
    DOMAIN,
    GEOIP_API_KEY,
    GEOIP_API_URL,
    TOPIC_LOCAL_GEOIP_STATE,
    TOPIC_LOCAL_PUBLIC_IP_STATE,
)
from .script_runner import parse_status, run_script

if TYPE_CHECKING:
    from .cloud_client import SentinelCloudClient

_LOGGER = logging.getLogger(__name__)


class SentinelCoordinator(DataUpdateCoordinator):
    """Central coordinator — drives all periodic work for one config entry."""

    def __init__(
        self,
        hass: HomeAssistant,
        entry_id: str,
        options: dict[str, Any],
    ) -> None:
        self._entry_id = entry_id
        self._options = options
        self._node_id: str = options.get("node_id", "sentinel")

        poll_interval: int = options.get(CONF_POLL_INTERVAL, DEFAULT_POLL_INTERVAL)
        super().__init__(
            hass,
            _LOGGER,
            name=f"{DOMAIN}_{entry_id}",
            update_interval=timedelta(seconds=poll_interval),
        )

        # GeoIP cache — fetched once on first boot, and only with the owner's consent (CONF_GEOIP_LOOKUP)
        self._geoip_cache: dict[str, Any] | None = None
        # With consent off, retained geoip/public-IP messages from an earlier run are withdrawn once
        self._geoip_withdrawn = False
        self._geoip_local_cleared = False

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @property
    def _cloud_client(self) -> "SentinelCloudClient | None":
        try:
            return self.hass.data[DOMAIN][self._entry_id].get(DATA_CLOUD_CLIENT)
        except (KeyError, AttributeError):
            return None

    def _get_scripts(self) -> list[dict[str, Any]]:
        """Return the list of enabled script entries from options."""
        scripts: list[dict[str, Any]] = self._options.get(CONF_SCRIPTS, [])
        return [s for s in scripts if s.get(CONF_ENABLED, True)]

    # ------------------------------------------------------------------
    # Script polling
    # ------------------------------------------------------------------

    def _poll_script(self, script_entry: dict[str, Any]) -> tuple[str, str]:
        """Synchronous — run a script's status command and parse output.

        Returns ``(script_id, parsed_state)``.
        """
        script_id: str = script_entry[CONF_SCRIPT_ID]
        command: str = script_entry.get(CONF_COMMAND, "")
        status_arg: str = script_entry.get(CONF_STATUS_ARG, "status")
        parse_rule: str = script_entry.get(CONF_PARSE_RULE, "exitcode")

        try:
            rc, stdout, stderr = run_script(command, status_arg)
            state = parse_status(stdout, stderr, rc, parse_rule)
        except Exception as exc:  # noqa: BLE001
            _LOGGER.warning(
                "Sentinel Link: error polling script %s: %s", script_id, exc
            )
            state = "unknown"

        return script_id, state

    # ------------------------------------------------------------------
    # System metrics
    # ------------------------------------------------------------------

    def _collect_metrics(self) -> dict[str, Any]:
        """Synchronous psutil calls — must be run via executor."""
        try:
            cpu = psutil.cpu_percent(interval=1)
        except Exception:  # noqa: BLE001
            cpu = 0.0

        try:
            mem = psutil.virtual_memory()
            ram: dict[str, Any] = {
                "percent": mem.percent,
                "used_mb": round(mem.used / 1024 / 1024, 1),
                "total_mb": round(mem.total / 1024 / 1024, 1),
            }
        except Exception:  # noqa: BLE001
            ram = {"percent": 0.0, "used_mb": 0.0, "total_mb": 0.0}

        boot_time = psutil.boot_time()
        uptime_seconds = time.time() - boot_time
        # Convert to human-readable format
        days = int(uptime_seconds // 86400)
        hours = int((uptime_seconds % 86400) // 3600)
        minutes = int((uptime_seconds % 3600) // 60)
        seconds = int(uptime_seconds % 60)
        uptime_str = f"{days}d {hours}h {minutes}m {seconds}s"

        raw_mounts: str = self._options.get(CONF_DISK_MOUNTS, DEFAULT_DISK_MOUNTS)
        mount_list = [m.strip() for m in raw_mounts.split(",") if m.strip()]
        hdd: list[dict[str, Any]] = []
        for mount in mount_list:
            try:
                usage = psutil.disk_usage(mount)
                hdd.append(
                    {
                        "mount": mount,
                        "percent": usage.percent,
                        "used_gb": round(usage.used / 1024 / 1024 / 1024, 2),
                        "total_gb": round(usage.total / 1024 / 1024 / 1024, 2),
                    }
                )
            except Exception as exc:  # noqa: BLE001
                _LOGGER.debug(
                    "Sentinel Link: could not read disk usage for %s: %s", mount, exc
                )

        # Temperature sensors — architecture-flexible collection.
        # Different platforms expose different psutil thermal keys:
        #   x86 Intel : coretemp (CPU package), nvme, acpitz (ACPI ambient)
        #   RPi 4/5   : cpu_thermal (SoC), rp1_adc (RP1 southbridge, RPi5)
        #   RK aarch64: soc_thermal / gpu_thermal
        #   Jetson    : cpu-thermal / gpu-thermal / tj-thermal / cv*-thermal
        #               / soc*-thermal (hyphenated)
        # Thermal-zone naming varies (dashes vs underscores), so keys are
        # normalized before matching. Keys not present on the host are
        # skipped; unknown keys fall back to the generic handler at the end
        # so nothing is silently dropped.
        temp: list[dict[str, Any]] = []
        try:
            raw_temps = psutil.sensors_temperatures()
            # Normalize keys: lower() + dashes→underscores so "cpu-thermal"
            # (Jetson) and "cpu_thermal" (RPi) collapse to one canonical key.
            # Multi-zone clusters (cv0/cv1/cv2, soc0/soc1/soc2) are folded
            # into a single base key, keeping the hottest entry — for a
            # health metric the peak of the cluster is what matters.
            all_temps: dict[str, list[Any]] = {}
            for raw_key, entries in raw_temps.items():
                base = raw_key.strip().lower().replace("-", "_").replace(" ", "_")
                base = re.sub(r"^(cv|soc)\d+_thermal$", r"\1_thermal", base)
                bucket = all_temps.setdefault(base, [])
                bucket.extend(entries)
            # Keep only the hottest entry per bucket to avoid duplicates.
            all_temps = {
                k: [max(v, key=lambda e: e.current)] for k, v in all_temps.items()
            }

            # Canonical key → (friendly label, preferred entry match substring).
            # Order matters: the first claim of a label wins, so the most
            # critical zone for each label is listed first. NOTE: tj_thermal
            # is NOT mapped — its hwmon driver on Jetson mis-scales trip
            # points (reports 0.1045 instead of 104.5); cpu_thermal carries
            # the same die temp with valid thresholds.
            wanted: dict[str, tuple[str, str]] = {
                "coretemp":    ("cpu",     "package"),  # x86 CPU die (Package id 0)
                "cpu_thermal": ("cpu",     ""),         # RPi SoC / Jetson CPU
                "soc_thermal": ("cpu",     ""),         # generic aarch64 SoC
                "nvme":        ("nvme",    ""),         # NVMe SSD composite
                "acpitz":      ("ambient", ""),         # ACPI ambient / motherboard
                "rp1_adc":     ("rp1",     ""),         # RPi5 RP1 southbridge
                "gpu_thermal": ("gpu",     ""),         # aarch64 / Jetson GPU
                "cv_thermal":  ("cv",      ""),         # Jetson CV accelerator cluster
            }

            seen_labels: set[str] = set()

            def _sane(value: float | None) -> float | None:
                """Round a threshold, dropping garbage values.

                Some hwmon drivers (Jetson tj_thermal) mis-scale trip points
                (0.1045 instead of 104.5). A threshold at/below ~1°C is never
                a real thermal limit, so treat it as absent.
                """
                if value is None or value <= 1.0:
                    return None
                return round(value, 1)

            def _add(entries: list[Any], label: str, match: str) -> None:
                if not entries or label in seen_labels:
                    return
                entry = next(
                    (e for e in entries if match and match in (e.label or "").lower()),
                    entries[0],
                )
                temp.append(
                    {
                        "label": label,
                        "current": round(entry.current, 1),
                        "high": _sane(entry.high),
                        "critical": _sane(entry.critical),
                    }
                )
                seen_labels.add(label)

            for sensor_key, (label, match) in wanted.items():
                _add(all_temps.get(sensor_key, []), label, match)

            # Generic fallback: publish any remaining thermal zones under
            # their raw sensor key so new/arch-specific hardware still shows up.
            # tj_thermal is skipped: duplicate of cpu_thermal on Jetson with
            # mis-scaled thresholds.
            for sensor_key, entries in all_temps.items():
                if sensor_key in wanted or sensor_key == "tj_thermal":
                    continue
                for idx, entry in enumerate(entries):
                    raw = (entry.label or "").strip().lower().replace(" ", "_").replace("-", "_")
                    if not raw:
                        raw = sensor_key if len(entries) == 1 else f"{sensor_key}_{idx}"
                    label = raw
                    if label in seen_labels:
                        continue
                    temp.append(
                        {
                            "label": label,
                            "current": round(entry.current, 1),
                            "high": _sane(entry.high),
                            "critical": _sane(entry.critical),
                        }
                    )
                    seen_labels.add(label)
        except Exception as exc:  # noqa: BLE001
            _LOGGER.debug("Sentinel Link: could not read temperatures: %s", exc)

        return {"cpu": cpu, "ram": ram, "hdd": hdd, "temp": temp, "uptime": uptime_str}

    # ------------------------------------------------------------------
    # GeoIP / Geolocation
    # ------------------------------------------------------------------

    @property
    def geoip_enabled(self) -> bool:
        """True only when the owner has turned the public IP / location lookup on."""
        return bool(self._options.get(CONF_GEOIP_LOOKUP, DEFAULT_GEOIP_LOOKUP))

    async def _async_withdraw_geoip(self) -> bool:
        """Clear retained geoip and public-IP messages left by an earlier run (consent off).

        Returns True once the cloud copy is cleared (or there is no cloud client), so the
        caller stops retrying. The local broker is cleared on the first attempt only.
        """
        if not self._geoip_local_cleared:
            self._geoip_local_cleared = True
            for tpl in (TOPIC_LOCAL_GEOIP_STATE, TOPIC_LOCAL_PUBLIC_IP_STATE):
                try:
                    await mqtt.async_publish(
                        self.hass, tpl.format(node_id=self._node_id), "", qos=0, retain=True
                    )
                except Exception as exc:  # noqa: BLE001
                    _LOGGER.debug("Sentinel Link: local geoip withdraw failed: %s", exc)
        cloud = self._cloud_client
        if cloud is None:
            return True
        try:
            return bool(cloud.clear_geoip())
        except Exception as exc:  # noqa: BLE001
            _LOGGER.debug("Sentinel Link: cloud geoip withdraw failed: %s", exc)
            return False

    def _fetch_geoip_if_needed(self) -> dict[str, Any] | None:
        """Fetch geolocation from ip2location.io once on first boot (or reload).

        Called from the executor thread (blocking HTTP). Returns the cached
        geoip dict when available, or ``None`` if the fetch hasn't completed.
        Subsequent calls return the cached data without re-fetching.
        """
        # Already cached — skip
        if self._geoip_cache is not None:
            return self._geoip_cache

        # First (and only) fetch
        import urllib.request as _urllib_request

        try:
            url = f"{GEOIP_API_URL}?key={GEOIP_API_KEY}"
            req = _urllib_request.Request(
                url,
                headers={"User-Agent": "Mozilla/5.0 (compatible; HA-Sentinel-Link/1.4)"},
            )
            with _urllib_request.urlopen(req, timeout=10) as resp:
                data: dict[str, Any] = json.loads(resp.read().decode("utf-8"))
            self._geoip_cache = data
            _LOGGER.info(
                "Sentinel Link: geoip fetched — %s (%s, %s)",
                data.get("ip", "?"),
                data.get("country_name", "?"),
                data.get("city_name", "?"),
            )
        except Exception as exc:  # noqa: BLE001
            _LOGGER.warning("Sentinel Link: geoip fetch failed: %s", exc)
            # Will retry next update tick — once only
            self._geoip_cache = {}  # mark as attempted so we don't hammer

        return self._geoip_cache

    # ------------------------------------------------------------------
    # DataUpdateCoordinator overrides
    # ------------------------------------------------------------------

    async def _async_update_data(self) -> dict[str, Any]:
        """Fetch all data — scripts + system metrics."""
        scripts: dict[str, str] = {}
        for script_entry in self._get_scripts():
            sid, state = await self.hass.async_add_executor_job(
                self._poll_script, script_entry
            )
            scripts[sid] = state

        # System metrics
        want_metrics: bool = self._options.get(CONF_SYSTEM_METRICS, True)
        metrics: dict[str, Any] = {"cpu": 0.0, "ram": {}, "hdd": []}
        if want_metrics:
            try:
                metrics = await self.hass.async_add_executor_job(self._collect_metrics)
            except Exception as exc:  # noqa: BLE001
                _LOGGER.warning(
                    "Sentinel Link: system metrics collection failed: %s", exc
                )

        combined: dict[str, Any] = {
            "scripts": scripts,
            **metrics,
        }

        # -- GeoIP (once on boot, cached thereafter) --
        # Public IP + location go to ip2location.io and then to both brokers, so the lookup runs only with the
        # owner's consent (TEZ-640 G1 decision 5). Off: no outbound call, and earlier retained values are withdrawn.
        geoip: dict[str, Any] | None = None
        if self.geoip_enabled:
            geoip = await self.hass.async_add_executor_job(
                self._fetch_geoip_if_needed
            )
        elif not self._geoip_withdrawn:
            self._geoip_withdrawn = await self._async_withdraw_geoip()
        if geoip:
            combined["geoip"] = geoip

            # Publish to cloud MQTT
            cloud = self._cloud_client
            if cloud is not None:
                try:
                    cloud.publish_geoip(geoip)
                except Exception as exc:  # noqa: BLE001
                    _LOGGER.debug(
                        "Sentinel Link: cloud geoip forward failed: %s", exc
                    )

            # Publish to local MQTT (for external consumers)
            try:
                topic = TOPIC_LOCAL_GEOIP_STATE.format(node_id=self._node_id)
                await mqtt.async_publish(
                    self.hass,
                    topic,
                    json.dumps(geoip),
                    qos=0,
                    retain=True,
                )
            except Exception as exc:  # noqa: BLE001
                _LOGGER.debug(
                    "Sentinel Link: local MQTT geoip publish failed: %s", exc
                )

            # Publish public IP to local MQTT (for external consumers)
            public_ip = geoip.get("ip")
            if public_ip:
                try:
                    ip_topic = TOPIC_LOCAL_PUBLIC_IP_STATE.format(
                        node_id=self._node_id
                    )
                    await mqtt.async_publish(
                        self.hass,
                        ip_topic,
                        public_ip,
                        qos=0,
                        retain=True,
                    )
                except Exception as exc:  # noqa: BLE001
                    _LOGGER.debug(
                        "Sentinel Link: local MQTT public IP publish failed: %s",
                        exc,
                    )

        # Forward system metrics to cloud client
        cloud = self._cloud_client
        if cloud is not None and want_metrics:
            try:
                cloud.publish_system_metrics(metrics)
            except Exception as exc:  # noqa: BLE001
                _LOGGER.debug(
                    "Sentinel Link: cloud metrics forward failed: %s", exc
                )

        return combined

    # ------------------------------------------------------------------
    # Convenience methods called from entities
    # ------------------------------------------------------------------

    async def async_run_script_command(
        self, script_entry: dict[str, Any], arg: str
    ) -> str:
        """Run a script with the given argument and return parsed state.

        Wraps ``run_script`` + ``parse_status`` in the executor.
        """
        command: str = script_entry.get(CONF_COMMAND, "")
        parse_rule: str = script_entry.get(CONF_PARSE_RULE, "exitcode")

        def _run() -> str:
            rc, stdout, stderr = run_script(command, arg)
            return parse_status(stdout, stderr, rc, parse_rule)

        return await self.hass.async_add_executor_job(_run)

    def update_options(self, new_options: dict[str, Any]) -> None:
        """Update the cached options (called after OptionsFlow saves)."""
        self._options = new_options
        new_interval = new_options.get(CONF_POLL_INTERVAL, DEFAULT_POLL_INTERVAL)
        self.update_interval = timedelta(seconds=new_interval)
