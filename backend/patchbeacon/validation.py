"""Validate CSAF JSON without following arbitrary schema references."""
import json
from urllib.parse import urldefrag
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012
from referencing.exceptions import NoSuchResource

SCHEMAS = {
    "2.0": "https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json",
    "2.1": "https://docs.oasis-open.org/csaf/csaf/v2.1/cs01/schema/csaf.json",
}
OASIS = "https://docs.oasis-open.org/csaf/csaf/v2.1/schema/"
OASIS_RELEASE = "https://docs.oasis-open.org/csaf/csaf/v2.1/cs01/schema/"
REFERENCES = {OASIS + name: OASIS_RELEASE + name for name in
              ("csaf.json", "meta.json", "extension-content.json", "extension-metadata.json", "extension-metaschema.json")}
for version in ("2.0", "3.0", "3.1", "4.0"):
    url = f"https://www.first.org/cvss/cvss-v{version}.json"
    REFERENCES[url] = url

def strict_json(payload: bytes):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result

    def reject_constant(value):
        raise ValueError("Non-standard JSON number")

    return json.loads(payload.decode("utf-8"), object_pairs_hook=pairs, parse_constant=reject_constant)

class DocumentValidator:
    def __init__(self, client):
        self.client = client
        self.validators = {}
        self.resources = {}
        self.registry = Registry(retrieve=self.retrieve)

    def retrieve(self, uri):
        uri = urldefrag(uri)[0]
        if uri not in REFERENCES:
            raise NoSuchResource(ref=uri)
        if uri not in self.resources:
            schema = strict_json(self.client.get(REFERENCES[uri], max_bytes=2 * 1024 * 1024).content)
            self.resources[uri] = Resource.from_contents(schema, default_specification=DRAFT202012)
        return self.resources[uri]

    def validate(self, payload: bytes):
        document = strict_json(payload)
        version = document["document"]["csaf_version"]
        if version not in SCHEMAS:
            raise ValueError("Unsupported CSAF version")
        if version not in self.validators:
            schema = strict_json(self.client.get(SCHEMAS[version], max_bytes=2 * 1024 * 1024).content)
            self.validators[version] = Draft202012Validator(
                schema, registry=self.registry, format_checker=FormatChecker())
        self.validators[version].validate(document)
        tlp = document["document"].get("distribution", {}).get("tlp", {}).get("label")
        if tlp is not None and tlp.upper() not in ("WHITE", "CLEAR"):
            raise ValueError("Non-public TLP document rejected")
        return document
