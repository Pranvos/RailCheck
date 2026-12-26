import httpx
from fastapi import APIRouter, UploadFile

router = APIRouter()

def check_package(name: str, version: str):
    # Sends a message to "https://api.osv.dev/v1/query", and waits for response 
    response = httpx.post(
        # address
        "https://api.osv.dev/v1/query",
        # message sent, were sending the specific package, where it's from and its version
        json={"package": {"name": name, "ecosystem": "PyPI"}, "version": version},
        # wait for 10 seconds, not forever
        timeout=10,
    )
    # if the website responds with an error, we show it here 
    response.raise_for_status() 

    # convert reply from text into Python data we can work withe
    data = response.json()
    # list of vulnerabilities ("problems")
    vulns = data.get("vulns", [])
    ids = []

    for v in vulns:
        ids.append(v["id"])

    return ids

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
    text = file.file.read().decode("utf-8-sig")
    print(file.filename, len(text.splitlines()), text[:80])
    return check_lines(text.splitlines())