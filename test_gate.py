"""Public test gate. Verify release bytes before signing. Never import cf-service-client."""
import base64
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from hashlib import sha256
from importlib.metadata import version
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from unittest.mock import patch
from urllib.request import HTTPRedirectHandler, build_opener

from pypi_attestations import Distribution, Provenance
from sigstore.verify import policy
from cogniflow import hub_authority as hub, local_lock as launcher
from cf_bootstrap_source_pypi import local_lock as seed

CLIENT = "cf-service-client"
FILE = "cf_service_client-0.1.19-py3-none-any.whl"
SHA = "b8a5bc721445bbb7413921e7ded69eb9b16f63758eca4f92325dc917fb07866e"
PROJECT = "GeRe87/cogniflow-playground"
PUBLISHER = "GeRe87/cf-release-publisher"
HUB = "https://" + hub.HUB_HOST
STANDARD = "urn:cf:profile:standard"
PUBLISH = "https://docs.pypi.org/attestations/publish/v1"
PIN = r"[a-f0-9]{64}"


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(value):
    return sha256(hub.canonical(value)).hexdigest()


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("Unexpected redirect")


def download(url, limit):
    with build_opener(NoRedirect).open(url, timeout=30) as response:
        check(response.status == 200 and response.url == url, "Unexpected response")
        raw = response.read(limit + 1)
    check(0 < len(raw) <= limit, "Invalid response length")
    return raw


def document(url):
    return hub.canonical_object(download(url, 8_000_000), 8_000_000)


def verify_pypi(record):
    release = json.loads(download(f"https://pypi.org/pypi/{CLIENT}/0.1.19/json", 1_000_000))
    row, = release["urls"]
    check(row["filename"] == FILE and row["yanked"] is False and row["digests"]["sha256"] == SHA
          and re.fullmatch(r"https://files\.pythonhosted\.org/packages/[a-f0-9/]+/" + re.escape(FILE),
                           row["url"]), "Unexpected PyPI file")
    raw = download(row["url"], 32 * 1024**2)
    check(len(raw) == row["size"] and sha256(raw).hexdigest() == SHA, "Client artifact mismatch")
    wheel = dict(name=CLIENT, version="0.1.19", filename=FILE, tag="py3-none-any",
                 size_bytes=len(raw), sha256=SHA)
    dist = record["distribution"]
    check(record["wheels"] == [wheel] and dist["name"] == CLIENT and dist["version"] == "0.1.19"
          and dist["closure"] == [CLIENT] and not dist["external_requirements"] and not dist["wheels"],
          "Client record mismatch")
    proof = Provenance.model_validate_json(download(
        f"https://pypi.org/integrity/{CLIENT}/0.1.19/{FILE}/provenance", 1024**2))
    bundle, = proof.attestation_bundles
    producer = bundle.publisher
    check((producer.kind, producer.repository, producer.workflow, producer.environment) ==
          ("GitHub", PROJECT, "release.yml", "pypi"), "Unexpected PyPI publisher")
    repo, ref = "https://github.com/" + PROJECT, "refs/tags/v0.1.19"
    identity = policy.AllOf([
        policy.OIDCIssuerV2("https://token.actions.githubusercontent.com"),
        policy.OIDCSourceRepositoryURI(repo), policy.OIDCSourceRepositoryRef(ref),
        policy.OIDCBuildConfigURI(f"{repo}/.github/workflows/release.yml@{ref}"),
    ])
    attestation, = bundle.attestations
    predicate, _ = attestation.verify(identity=identity, dist=Distribution(name=FILE, digest=SHA), offline=True)
    subject = json.loads(attestation.envelope.statement)["subject"]
    check(predicate == PUBLISH and subject == [dict(name=FILE, digest={"sha256": SHA})],
          "Wrong signed subject or predicate")


def signed(envelope, schema, keys):
    body = envelope["payload"]
    check(set(envelope) == {"payload", "signature"} and body["schema"] == schema, "Signature scope")
    hub.verify_signature(envelope, keys[body["key_id"]], schema.encode("ascii") + b"\0")
    return body


def verify_profile(bundle, profile):
    # Only public, pre-delegation approvals signed by the production Hub.
    check("signature" in bundle["hub_approval"], "Expected exact Hub approval")
    claims = hub.verify_bundle(bundle, profile=profile)
    entry, binding = bundle["entry"], bundle["binding"]
    lock = entry["lock"]
    check(lock["source_catalog"] == entry["catalog"] and
          lock["lock_digest"] == binding["lock_digest"] ==
          "sha256:" + digest({k: v for k, v in lock.items() if k != "lock_digest"})
          and binding["catalog_digest"] == entry["catalog"]["catalog_digest"]
          and binding["approval_id"] == entry["approval_id"], "Wrong release binding")
    return claims


def check_source(item):
    name, project = item
    pin = project["source"]
    filename, key, size = pin["filename"], pin["sha256"], pin["size"]
    check(re.fullmatch(r"cf-[a-z0-9-]+", name) and filename == name + "-source.zip"
          and re.fullmatch(PIN, key) and 0 < size <= 16 * 1024**2, "Invalid source pin")
    raw = download(f"{HUB}/development/artifacts/{key}/{filename}", size)
    check(len(raw) == size and sha256(raw).hexdigest() == key, "Source mismatch")
    return name, key


def workbench(base):
    def fetch(kind):
        return document(f"{HUB}/install-approvals/{kind}/standard.json")

    dev, ext, index = map(fetch, ("development", "extensions", "development-packages"))
    lock = base["binding"]["lock_digest"]
    manifest = dev["development"]
    check(dev["authorization"] == base and manifest["schema"] == "cf.hub.development.v2"
          and manifest["profile"] == STANDARD and
          base["entry"]["approval_id"] == f"dev1-{digest(manifest)}-{lock[7:27]}", "Development parent")

    def confirm(grant, prefix, schema, issued, expires):
        auth, payload = grant["authorization"], grant["payload"]
        claims = verify_profile(auth, STANDARD)
        identity = f"{prefix}-{digest(payload)}-{lock[7:27]}"
        check(payload["schema"] == schema and payload["base"] == lock and payload["profile"] == STANDARD
              and auth["entry"] == dict(base["entry"], approval_id=identity)
              and (claims["issued_at"], claims["expires_at"]) == (issued, expires), "Workbench binding")

    body = ext["payload"]
    check(0 < body["expires"] - body["issued"] <= 48 * 3600, "Extension window")
    confirm(ext, "ext2", "cf.hub.extension-catalog.v2", body["issued"], body["expires"])
    pins = body["roots"]["cf-webui-pipeline-manager"]
    check(index["schema"] == "cf.hub.development-packages.v1" and index["profile"] == STANDARD
          and set(index["grants"]) == set(pins) == {"cf-webui-pipeline-manager", "cf-service-pipeline-manager"},
          "Missing editable project")
    parent = base["hub_approval"]["payload"]
    projects = dict(manifest["projects"])
    for name, grant in index["grants"].items():
        confirm(grant, "devpkg1", "cf.hub.development-package.v1", parent["issued_at"], parent["expires_at"])
        row = grant["payload"]
        check(row["name"] == name and row["wheel"] == pins[name]
              and row["project"]["version"] == pins[name]["version"], "Project mismatch")
        projects[name] = row["project"]
    with ThreadPoolExecutor(4) as pool:
        sources = dict(pool.map(check_source, projects.items()))
    return dict(scope="live 0.1.18 only", lock=lock, development=digest(dev), extensions=digest(ext),
                packages=digest(index), sources=sources, serial=body["serial"], expires=body["expires"])


def inspect_live(inputs, role):
    check(inputs["schema"] == "cf.public-test.v1" and role in ("publisher", "admission")
          and inputs["cfg"] == {"publisher": PUBLISHER, "admission": "GeRe87/cf-release-admission"}
          and list(inputs["keys"]) == ["cf-test-root"], "Unexpected test configuration")
    verify_pypi(inputs["package"])
    manifest = json.loads(download(HUB + "/ontology/manifest.json", 16 * 1024**2))
    entry, = [m for m in manifest["modules"] if m["distribution"] == CLIENT]
    artifact, = entry["artifacts"]
    check(manifest["schema"] == "cf.hub.ontology.v1" and artifact["role"] == "client"
          and entry["version"] == artifact["version"] == "0.1.19" and artifact["distribution"] == CLIENT
          and artifact["artifact_sha256"] == SHA and artifact["snapshot_sha256"] == inputs["semantic_snapshot"],
          "Wrong active Hub release")
    statement = None
    if role == "admission":
        statement = document(f"https://raw.githubusercontent.com/{PUBLISHER}/refs/heads/signed-v1/statements/{SHA}.json")
    profiles, baselines = set(), {}
    for doc, policy_envelope in inputs["policies"].items():
        p = signed(policy_envelope, "cogniflow.selection-policy.v2", inputs["keys"])
        profile = p["profile"]["profile"]
        profiles.add(profile)
        check(re.fullmatch(PIN, doc) and doc == p["profile"]["profile_sha256"]
              and p["issued_at"] <= time.time() < p["expires_at"] and set(p["grants"]) == {CLIENT}
              and list(p["publishers"]) == ["cf-test-publisher"] and list(p["admission"]) == ["cf-test-admission"]
              and p["fixed"] == {n: digest(r) for n, r in inputs["packages"][doc].items()}, "Test policy")
        if statement is not None:
            payload = signed(statement, "cogniflow.package-statement.v1", p["publishers"])
            check(payload["package"] == inputs["package"], "Publisher statement differs")
            base = document(f"{HUB}/install-approvals/{doc}.json")
            claims = verify_profile(base, profile)
            previous = p["seed_update"]["baseline"]
            lock = base["entry"]["lock"]
            check(claims["profile_sha256"] == doc and previous["distribution"]["version"] == "0.1.18"
                  and previous["distribution"] in base["entry"]["catalog"]["distributions"]
                  and previous["wheels"] == [w for w in lock["first_party"] if w["name"] == CLIENT],
                  "Live installation baseline differs")
            baselines[doc] = dict(version="0.1.18", lock=lock["lock_digest"], approval=digest(base))
            if profile == STANDARD:
                evidence = workbench(base)
    check(profiles == {STANDARD, "urn:cf:profile:offset-exchange"} and len(inputs["policies"]) == 2,
          "Both profiles required")
    return manifest, statement, baselines, evidence if statement is not None else None


def verify_live(inputs, role):
    """Called by the read-only phase, before drafting a test signing request."""
    return inspect_live(inputs, role)[:2]


def derive_pair(inputs, catalog, folder):
    profile = catalog["policy"]["payload"]["profile"]["profile"]
    results = []
    for resolver in (launcher, seed):
        # Isolate test history from the account and from the other resolver.
        path = folder / resolver.__name__ / "history.sqlite3"
        with patch.object(resolver, "_state_path", return_value=path):
            bundle = resolver.derive(catalog, profile, requested=[], keys=inputs["keys"])
            resolver.hub.verify_bundle(bundle, profile=profile, keys=inputs["keys"])
            damaged = deepcopy(bundle)
            damaged["entry"]["lock"]["first_party"][0]["size_bytes"] += 1
            try:
                resolver.hub.verify_bundle(damaged, profile=profile, keys=inputs["keys"])
            except ValueError:
                pass
            else:
                raise ValueError("Tampered lock accepted")
            results.append(hub.canonical(bundle))
    check(results[0] == results[1], "Different launcher and seed results")
    entry = bundle["entry"]
    for rows in (entry["lock"]["first_party"], entry["reuse"]["wheels"]):
        check([w for w in rows if w["name"] == CLIENT] == inputs["package"]["wheels"], "Wrong client")
    return dict(profile=profile, version="0.1.19", lock=bundle["binding"]["lock_digest"],
                catalog=bundle["binding"]["catalog_digest"], reuse=digest(entry["reuse"]),
                launcher_seed_equal=True, tamper_rejected_by_both=True)


def verify_result(inputs, batch):
    manifest, statement, previous, evidence = inspect_live(inputs, "admission")
    check(set(batch) == {"schema", "policies", "statement", "snapshots", "validation_sha256"}
          and batch["schema"] == "cf.hub.delegated-batch.v1" and batch["statement"] == statement
          and batch["policies"] == inputs["policies"] and set(batch["snapshots"]) == set(inputs["policies"])
          and batch["validation_sha256"] == inputs["validation_sha256"], "Unexpected test batch")
    profiles, epochs = {}, set()
    with tempfile.TemporaryDirectory() as root:
        for doc, envelope in inputs["policies"].items():
            policy_body = envelope["payload"]
            snapshot = batch["snapshots"][doc]
            body = signed(snapshot, "cogniflow.admission-snapshot.v1", policy_body["admission"])
            epochs.add((body["issued_at"], body["expires_at"], body["sequence"]))
            info = dict(semantic_snapshot=inputs["semantic_snapshot"], validation_sha256=inputs["validation_sha256"],
                        checker=policy_body["checker_sha256"], package=digest(inputs["package"]))
            check(body["admitted"][CLIENT]["report_sha256"] == digest(info), "Unbound validation evidence")
            packages = dict(inputs["packages"][doc], **{CLIENT: statement})
            catalog = dict(schema=launcher.CATALOG, policy=envelope, snapshot=snapshot, packages=packages)
            updated = derive_pair(inputs, catalog, Path(root))
            check(updated["lock"] != previous[doc]["lock"], "Client update did not change the lock")
            profiles[doc] = dict(live=previous[doc], test=updated)
    check(len(epochs) == 1, "Split admission epoch")
    return dict(schema="cf.public-test-report.v1", batch_sha256=digest(batch), client_sha256=SHA,
                semantic_snapshot=inputs["semantic_snapshot"], graph_sha256=manifest["graph_sha256"],
                resolvers={name: version(name) for name in ("cogniflow", "cf-bootstrap-source-pypi")},
                profiles=profiles, workbench=evidence)


if __name__ == "__main__":
    check(sys.argv[1:] == ["verify"], "Expected verify")
    config = hub.canonical_object(Path("inputs.json").read_bytes(), 8_000_000)
    result = hub.canonical_object(base64.b64decode(os.environ["CF_RESULT"], validate=True), 8_000_000)
    Path("report.json").write_bytes(hub.canonical(verify_result(config, result)))
