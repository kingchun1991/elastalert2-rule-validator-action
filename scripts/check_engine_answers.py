#!/usr/bin/env python3
"""Ask a running OpenSearch/Elasticsearch container the questions of
tests/engine_answers.json and print every answer that differs.

For maintainers, for example before supporting a new engine version. Start a
throwaway container first; it needs no network, the script uses `docker exec`:

  docker run -d --name engine --network none -e discovery.type=single-node \\
    -e DISABLE_SECURITY_PLUGIN=true -e DISABLE_INSTALL_DEMO_CONFIG=true \\
    opensearchproject/opensearch:2.19.1
  python3 scripts/check_engine_answers.py engine
  docker rm -f engine

Elasticsearch: add `--hostname localhost -e xpack.security.enabled=false`.
It creates and deletes the indices answers-0, answers-1, answers-2 and answers-q.
"""
import json
import subprocess
import sys
from pathlib import Path

ANSWERS = json.loads((Path(__file__).resolve().parents[1] / "tests/engine_answers.json").read_text(encoding="utf-8"))
KEYWORDS = ("level", "env", "user", "path", "tags", "code", "app_name", "errcode", "version", "url", "service")
OTHER_TYPES = {
    "src_ip": "ip", "ip6": "ip", "message": "text", "status": "long", "count": "long", "when": "date",
    "ts": "date", "epoch": "date", "latency": "double", "took": "double", "flag2": "boolean",
}
MAPPINGS = [
    {},  # dynamic: text with a .keyword sub-field
    {"date_detection": False,
     "dynamic_templates": [{"s": {"match_mapping_type": "string", "mapping": {"type": "keyword"}}}]},
    {"properties": {name: {"type": kind} for name, kind in {**dict.fromkeys(KEYWORDS, "keyword"), **OTHER_TYPES}.items()}},
]


def call(method: str, path: str, lines: list) -> dict:
    kind = "x-ndjson" if "_bulk" in path or "_msearch" in path else "json"
    proc = subprocess.run(
        ["docker", "exec", "-i", sys.argv[1], "curl", "-s", "-X", method, f"http://localhost:9200/{path}",
         "-H", f"Content-Type: application/{kind}", "--data-binary", "@-"],
        input="\n".join(json.dumps(line) for line in lines) + "\n", capture_output=True, text=True, timeout=100,
    )
    return json.loads(proc.stdout)


def search(index: str, queries: list) -> list:
    responses = []
    for start in range(0, len(queries), 400):
        lines = []
        for query in queries[start : start + 400]:
            lines += [{"index": index}, {"size": 100, "_source": False, "query": query}]
        responses += call("POST", "_msearch", lines)["responses"]
    return responses


def create(index: str, mapping: dict, documents: list) -> None:
    call("DELETE", index, [{}])
    call("PUT", index, [{"mappings": mapping, "settings": {"number_of_replicas": 0}}])
    lines = []
    for number, document in enumerate(documents):
        lines += [{"index": {"_id": str(number)}}, document]
    if call("POST", f"{index}/_bulk?refresh=true", lines).get("errors"):
        sys.exit(f"cannot index the documents into {index}")


def main() -> int:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    different = 0
    filters = [{"bool": {"filter": [row[0]]}} for row in ANSWERS["filters"]]
    for number, mapping in enumerate(MAPPINGS):
        create(f"answers-{number}", mapping, ANSWERS["documents"])
        for row, response in zip(ANSWERS["filters"], search(f"answers-{number}", filters)):
            got = None if "error" in response else sorted(int(hit["_id"]) for hit in response["hits"]["hits"])
            if got != row[number + 1]:
                different += 1
                print(f"mapping {number}: {json.dumps(row[0], ensure_ascii=False)}: recorded {row[number + 1]}, now {got}")
    create("answers-q", {"properties": {"m": {"type": "text"}}}, [{"m": "error"}])
    for name, refused in (("query_strings_accepted", False), ("query_strings_refused", True)):
        responses = search("answers-q", [{"query_string": {"query": text}} for text in ANSWERS[name]])
        for text, response in zip(ANSWERS[name], responses):
            if ("error" in response) != refused:
                different += 1
                print(f"query_string {text!r}: recorded {'refused' if refused else 'accepted'}, now the opposite")
    for name in ("answers-0", "answers-1", "answers-2", "answers-q"):
        call("DELETE", name, [{}])
    print(f"{len(filters)} filters, {different} answer(s) differ from {' and '.join(ANSWERS['engines'])}")
    return 1 if different else 0


if __name__ == "__main__":
    sys.exit(main())
