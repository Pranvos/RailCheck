import json
import httpx

response = httpx.post(
    "https://api.osv.dev/v1/query",
    json={"package": {"name": "jinja2", "ecosystem": "PyPI"}, "version": "2.4.1"},
    timeout=10,
)
response.raise_for_status()

first = response.json()["vulns"][0]   # just the first problem
print(json.dumps(first, indent=2))    # print it neatly

fixes = []

for package in first["affected"]:           # each affected package
    for span in package["ranges"]:          # each of its ranges
        for event in span["events"]:        # each event in that range
            if "fixed" in event:
                fixes.append(event["fixed"])

print(fixes)