#!/usr/bin/env python3
"""Apple Health XML export: targeted, offline PII reduction (Python 3 stdlib).

Keeps health values, metadata, dates, units, and nonidentifying device model data.
Removes identifiers, profile, clinical records, embedded GPS routes and free-text
records that may contain identifying notes.
Pseudonymizes all sourceName attributes to stable Source_0001-style aliases.

No file is changed without typing 'y'. The source ZIP is never modified.
Output is PSEUDONYMIZED, not anonymous; review before sharing.
"""

import argparse
from collections import Counter, defaultdict
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET
import zipfile

# The three keys explicitly selected after reviewing local examples.
USER_SELECTED_METADATA_KEYS = {
    "HKMetadataKeySyncIdentifier",   # provider-specific tracking identifier
    "sessionId",                     # session-specific tracking identifier
    "HKTimeZone",                    # was masked as REDACTED in the local preview
}

# Additional identifiers the earlier 'dropped only' report may not have shown.
# These names follow Apple HealthKit metadata naming conventions. We remove them
# only if encountered (no corresponding items were shown in the user's report).
ADDITIONAL_IDENTIFIER_KEYS = {
    "HKExternalUUID", "HKMetadataKeyExternalUUID",
    "HKMetadataKeyDeviceSerialNumber", "HKMetadataKeyUDIDeviceIdentifier",
    "HKMetadataKeyUDIProductionIdentifier", "HKMetadataKeyDigitalSignature",
    "HKMetadataKeyDeviceName", "HKMetadataKeyDeviceUUID",
}

EMAIL = re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}")
NUMBER = re.compile(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?\Z")
HK_ENUM = re.compile(r"HK[A-Za-z0-9_]+\Z")
UUID = re.compile(r"\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b")
DEVICE_FIELD = re.compile(
    r"(?:^|,\s*)(manufacturer|model|hardware|software|firmware|creation date|name|"
    r"serialNumber|localIdentifier|udiDeviceIdentifier|uuid)\s*:\s*", re.I
)
SAFE_DEVICE_FIELDS = {"manufacturer", "model", "hardware", "software", "firmware", "creation date"}


def sanitized_device(raw):
    """Retain known descriptive device properties; drop owner name and unique IDs."""
    fields = list(DEVICE_FIELD.finditer(raw))
    kept = []
    for i, match in enumerate(fields):
        key = match.group(1).lower()
        if key not in SAFE_DEVICE_FIELDS:
            continue
        end = fields[i + 1].start() if i + 1 < len(fields) else len(raw)
        value = raw[match.end():end].strip(" ,>\t\r\n")
        if value and not EMAIL.search(value) and not UUID.search(value):
            kept.append(f"{key}:{value}")
    return ", ".join(kept) if kept else None


def stream_export(archive, xml_filename):
    """Stream ('root', attrs) then ('element', top-level subtree) without loading XML."""
    with archive.open(xml_filename) as fh:
        depth = 0
        root = None
        for event, el in ET.iterparse(fh, events=("start", "end")):
            if event == "start":
                depth += 1
                if depth == 1:
                    if el.tag != "HealthData":
                        raise ValueError(f"Expected <HealthData>, got <{el.tag}>")
                    root = el
                    yield "root", dict(el.attrib)
            else:
                if depth == 2:
                    yield "element", el
                    root.clear()
                depth -= 1


def example(store, category, key, value, limit):
    if store is not None and len(store[(category, key)]) < limit:
        store[(category, key)].append(value)


def transform(el, counts, removed_keys, sources, samples, opts):
    tag = el.tag
    if tag == "Me":
        counts["Profile <Me> removed"] += 1
        example(samples, "removed", "Profile <Me>",
                ET.tostring(el, encoding="unicode").strip(), opts.examples_per_key)
        return None
    if tag in {"ClinicalRecord", "MedicalRecord"}:
        counts[f"Clinical element <{tag}> removed"] += 1
        example(samples, "removed", f"Clinical element <{tag}>",
                ET.tostring(el, encoding="unicode").strip(), opts.examples_per_key)
        return None
    if tag == "WorkoutRoute":
        counts["Embedded workout routes removed"] += 1
        example(samples, "removed", "Embedded workout routes",
                ET.tostring(el, encoding="unicode").strip(), opts.examples_per_key)
        return None

    if tag == "MetadataEntry":
        key = el.get("key", "")
        value = el.get("value", "")
        selected_keys = USER_SELECTED_METADATA_KEYS - ({"HKTimeZone"} if opts.keep_timezone else set())
        if key in selected_keys or key in ADDITIONAL_IDENTIFIER_KEYS or EMAIL.search(value):
            label = key or "(missing key)"
            counts["Metadata entries removed"] += 1
            removed_keys[label] += 1
            example(samples, "metadata", label,
                    ET.tostring(el, encoding="unicode").strip(), opts.examples_per_key)
            return None
        counts["Metadata entries preserved"] += 1
        if UUID.search(value):
            counts["Potential identifiers retained in metadata (UUID-like): review"] += 1
            example(samples, "warning", "UUID-like metadata retained",
                    ET.tostring(el, encoding="unicode").strip(), opts.examples_per_key)

    # Source names can contain custom device names; aliases preserve grouping.
    original_source = el.get("sourceName")
    if original_source is not None:
        if opts.keep_source_names:
            counts["Source names preserved (manual review needed)"] += 1
        else:
            if original_source not in sources:
                sources[original_source] = f"Source_{len(sources) + 1:04d}"
            el.set("sourceName", sources[original_source])
            counts["Source names pseudonymized"] += 1
            example(samples, "removed", "Source names pseudonymized",
                    f"sourceName={original_source!r} -> {sources[original_source]!r}",
                    opts.examples_per_key)

    # Device hardware/model information is useful, but names and per-device IDs
    # are not required for biometrics. Normalize only this attribute.
    device = el.get("device")
    if device is not None:
        if opts.keep_device:
            counts["Raw device attributes retained (may identify owner): review"] += 1
            example(samples, "warning", "Raw device attributes retained",
                    f"<{tag}> device={device!r}", opts.examples_per_key)
        else:
            safe = sanitized_device(device)
            if safe is None:
                del el.attrib["device"]
                counts["Device attributes removed (no safe descriptive properties)"] += 1
            else:
                el.set("device", safe)
                counts["Device attributes normalized (model/software retained)"] += 1
            if safe != device:
                example(samples, "removed", "Device details sanitized",
                        f"<{tag}> device={device!r} -> {safe!r}", opts.examples_per_key)

    # Nonstandard Record.value strings may be notes/comments with names. v3
    # removed these; keep that protection unless the user explicitly overrides.
    value = el.get("value")
    if tag == "Record" and value is not None:
        if not NUMBER.fullmatch(value) and not HK_ENUM.fullmatch(value):
            if not opts.keep_free_text:
                counts["Free-text/unusual Records removed"] += 1
                example(samples, "removed", "Free-text/unusual Records",
                        ET.tostring(el, encoding="unicode").strip(), opts.examples_per_key)
                return None
            counts["Free-text/unusual Records retained: review"] += 1
            example(samples, "warning", "Free-text/unusual Records retained",
                    f"<Record type={el.get('type')!r} value={value!r}>", opts.examples_per_key)
        counts["Records retained"] += 1

    # Preserve all other HealthKit attributes, nested records and metadata.
    for child in list(el):
        if transform(child, counts, removed_keys, sources, samples, opts) is None:
            el.remove(child)
    return el


def analyze_or_write(src, xml_name, out, opts):
    counts = Counter()
    removed_keys = Counter()
    sources = {}
    samples = defaultdict(list) if opts.show_dropped_examples else None
    with zipfile.ZipFile(src) as archive:
        for kind, value in stream_export(archive, xml_name):
            if kind == "root":
                if out is not None:
                    root = ET.Element("HealthData", value)
                    opening = ET.tostring(root, encoding="unicode", short_empty_elements=False)
                    # Parse serialization of the empty root to preserve any attrs.
                    opening = opening[:opening.index("></HealthData>") + 1]
                    out.write(b'<?xml version="1.0" encoding="UTF-8"?>\n')
                    out.write(opening.encode("utf-8") + b"\n")
                continue
            kept = transform(value, counts, removed_keys, sources, samples, opts)
            if out is not None and kept is not None:
                out.write(ET.tostring(kept, encoding="utf-8", short_empty_elements=True))
                out.write(b"\n")
        if out is not None:
            out.write(b"</HealthData>\n")
        return counts, removed_keys, sources, samples


def main():
    p = argparse.ArgumentParser(description="Targeted Apple Health PII cleaner, offline; original ZIP unchanged")
    p.add_argument("zipfile", type=Path, help="Original Apple Health ZIP, not an already-cleaned file")
    p.add_argument("--report-only", action="store_true", help="Inspect only; do not write anything")
    p.add_argument("--show-dropped-examples", action="store_true", help="Print raw XML values of removed entries and warnings (may contain PII)")
    p.add_argument("--show-metadata-keys", action="store_true", help="List removed keys and counts (default: yes)")
    p.add_argument("--examples-per-key", type=int, default=1, metavar="N", help="Number of examples per key, 1-10")
    p.add_argument("--keep-timezone", action="store_true", help="Preserve HKTimeZone; recommended for sleep/time-zone analysis")
    p.add_argument("--keep-source-names", action="store_true", help="Keep original sourceName values (could contain names)")
    p.add_argument("--keep-device", action="store_true", help="Keep unmodified device descriptions (may contain names/serials)")
    p.add_argument("--keep-free-text", action="store_true", help="Keep unusual text-based Record values (may contain private notes)")
    p.add_argument("--output", type=Path, help="Output ZIP path (default: apple_health_cleaned_v4.zip next to input)")
    opts = p.parse_args()
    if not 1 <= opts.examples_per_key <= 10:
        p.error("--examples-per-key must be 1-10")
    src = opts.zipfile.expanduser().resolve()
    dest = (opts.output or src.with_name("apple_health_cleaned_v4.zip")).expanduser().resolve()
    if not src.is_file():
        p.error(f"Input does not exist: {src}")
    if dest == src:
        p.error("Output cannot overwrite input")
    if dest.exists() and not opts.report_only:
        p.error(f"Output exists: {dest} (choose another path with --output)")

    try:
        with zipfile.ZipFile(src) as arc:
            matches = [f.filename for f in arc.infolist()
                       if not f.is_dir() and f.filename.rsplit("/", 1)[-1].lower() == "export.xml"]
            if len(matches) != 1:
                p.error(f"Expected exactly one export.xml, found {len(matches)}")
            xml_name = matches[0]
            other = [f.filename for f in arc.infolist() if not f.is_dir() and f.filename != xml_name]

        print("Scanning original ZIP locally; no files written yet...", flush=True)
        counts, dropped, sources, samples = analyze_or_write(src, xml_name, None, opts)
        print("\nProposed changes / review:")
        for label, n in sorted(counts.items()):
            print(f"  {label}: {n:,}")
        print(f"  Other ZIP files excluded (e.g. clinical/CDA, GPS): {len(other):,}")
        print(f"  Distinct source aliases: {len(sources):,}")
        print("\nRemoved metadata keys:")
        for key, n in dropped.most_common():
            print(f"  {key}: {n:,}")
        if not dropped:
            print("  (none)")
        if opts.show_dropped_examples:
            print("\nXML examples (may contain PII):")
            for (category, key), values in sorted(samples.items()):
                print(f"  [{category}] {key}:")
                for value in values:
                    print("    " + repr(value))
            if other:
                print("  Excluded file paths:")
                for name in other[:20]:
                    print("    " + repr(name))
        if counts.get("Raw device attributes retained (may identify owner): review") or counts.get("Free-text/unusual Records retained: review") or counts.get("Potential identifiers retained in metadata (UUID-like): review"):
            print("\nWARNING: retained values need review; --show-dropped-examples displays local examples.")
        print("Preserved: units, timestamps, HRV beat times, physiological values, non-targeted metadata, device model/software, export date.")
        print("Not anonymous: timestamps and measurement patterns can re-identify a person.")
        if opts.report_only:
            print("Report only; no files created or changed.")
            return
        if input("\nCreate sanitized ZIP? [y/N] ").strip().lower() != "y":
            print("Cancelled. Original unchanged.")
            return
        created = False
        try:
            with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as output:
                created = True
                with output.open("apple_health_export/export.xml", "w", force_zip64=True) as file_out:
                    written, _, _, _ = analyze_or_write(src, xml_name, file_out, opts)
                if written != counts:
                    raise RuntimeError("Input changed between inspection and writing; discarding output")
        except BaseException:
            if created and dest.exists():
                dest.unlink()
            raise
        print(f"Created: {dest}")
    except (ET.ParseError, ValueError, zipfile.BadZipFile, EOFError, OSError, RuntimeError) as exc:
        sys.exit(f"Error: {exc}")


if __name__ == "__main__":
    main()
