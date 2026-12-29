"""Check pinned PyPI requirements against OSV.

Accepts UTF-8 ``name==version`` lines and queries OSV online. Network/HTTP
errors return HTTP 502; invalid UTF-8 returns HTTP 400. This prototype ignores
unsupported lines and does not support other ecosystems, pagination, strict
response validation, or CI policy. Missing ``vulns`` may appear as no findings,
so empty results are not authoritative.
"""

import httpx
from fastapi import APIRouter, UploadFile, HTTPException

router = APIRouter()

def check_package(name: str, version: str):
    # ask OSV about this package and version
    response = httpx.post(
        "https://api.osv.dev/v1/query",
        json={"package": {"name": name, "ecosystem": "PyPI"}, "version": version},
        timeout=10,
    )
    response.raise_for_status()

    # the list of problems OSV found
    vulns = response.json().get("vulns", [])
    # the list of solutions found (versions that fix the vuln)
    found = []

    for v in vulns:
        fixes = []
        # loop through packages, skip if they are not the one we are looking for
        for package in v.get("affected", []):
            # skip other packages listed in the same problem
            if package.get("package", {}).get("name", "").lower() != name.lower():
                continue
            # 
            for span in package.get("ranges", []):
                # skip ranges that list git commit codes instead of versions
                if span.get("type") != "ECOSYSTEM":
                    continue
                for event in span.get("events", []):
                    if "fixed" in event:
                        fixes.append(event["fixed"])
        severity = v.get("database_specific", {}).get("severity", "UNKNOWN")
        found.append({"id": v["id"], "severity": severity, "fixed_in": fixes})

    return found

def check_lines(lines):
    results = {}
    for line in lines:
        line = line.split("#")[0].strip()
        if "==" not in line:
            continue
        name, version = line.split("==", 1)
        name = name.split("[")[0].strip()
        label = f"{name} {version}"
        results[label] = check_package(name, version.strip())
    return results

@router.post("/dependencies/check")

def check_upload(file: UploadFile):
    # 1: Attempt to read file as text
    try:
        raw_data = file.file.read()
        text = raw_data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="Please upload a text file.")

    try:
        results = check_lines(text.splitlines())
    except httpx.HTTPError:
        raise HTTPException(status_code=502, detail="Couldn't reach the vulnerability database.")

    # 2: Attempt to check file
    if not results:
        raise HTTPException(status_code=400, detail="No pinned (==) packages found.")

    return results