"""Deployment files are checked against the services that will read them."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import botocore.session
import pytest
import yaml
from botocore.validate import ParamValidator

from certmesh import renewal
from certmesh.cli import Exit
from certmesh.config import ENV_KEYS, SECRET_NAMES, load_settings
from certmesh.errors import RejectedError
from tests.helpers import FakeProvider, app_for

ROOT = Path(__file__).parents[2]
CHART = ROOT / "deploy/helm/certmesh"
ECS = ROOT / "deploy/ecs"
API = {"config": {"api": {"auth": {"issuer": "https://id.example", "audience": "certmesh"}}}}


@pytest.mark.parametrize(
    ("name", "service", "operation"),
    [
        ("renew-task.json", "ecs", "RegisterTaskDefinition"),
        ("api-task.json", "ecs", "RegisterTaskDefinition"),
        ("renew-schedule.json", "scheduler", "CreateSchedule"),
    ],
)
def test_ecs_files_match_the_service_model(name: str, service: str, operation: str):
    model = botocore.session.get_session().get_service_model(service)
    shape = model.operation_model(operation).input_shape
    report = ParamValidator().validate(json.loads((ECS / name).read_text()), shape)
    assert not report.has_errors(), report.generate_report()


@pytest.mark.parametrize("name", ["renew-task.json", "api-task.json"])
def test_ecs_tasks_use_valid_settings(name: str):
    [container] = json.loads((ECS / name).read_text())["containerDefinitions"]
    environ = {item["name"]: item["value"] for item in container["environment"]}
    assert set(environ) <= set(ENV_KEYS)
    assert {item["name"] for item in container["secrets"]} <= set(SECRET_NAMES)
    assert load_settings(environ=environ).state.backend == "secrets_manager"
    assert container["readonlyRootFilesystem"]


def test_example_configuration_is_valid():
    settings = load_settings(ROOT / "examples/certmesh.yaml", {})
    assert settings.venafi.read_timeout_seconds == 180


def test_python_example(tmp_path, clock, authority, monkeypatch):
    """The program from the README issues, does nothing, then renews."""
    fake = FakeProvider(authority, now=clock.runtime().now)
    app = app_for(tmp_path, clock, provider=fake.provider())
    spec = importlib.util.spec_from_file_location("example", ROOT / "examples/renew_in_python.py")
    example = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(example)
    monkeypatch.setattr(example, "open_app", lambda _settings: app)
    main = example.main
    monkeypatch.setattr("signal.signal", lambda *_args: None)
    assert main(["a.example"]) == 0
    assert main(["a.example"]) == 0
    assert len(fake.submissions) == 1
    clock.seconds += 61 * 86_400
    assert main(["a.example"]) == 0
    assert len(fake.submissions) == 2
    assert len(renewal.inventory(app.store())) == 1
    assert main(["*.b.example"]) == 0
    assert main(["*.b.example"]) == 0
    assert len(fake.submissions) == 3

    def refuse():
        raise RejectedError("no")

    fake.before_submit = refuse
    clock.seconds += 61 * 86_400
    assert main(["c.example"]) == 7
    assert "c.example" not in {item.name for item in renewal.inventory(app.store())}


# ------------------------------------------------------------------------ helm


def render(tmp_path: Path, *values: dict, fails: bool = False) -> list[dict] | str:
    helm = shutil.which("helm")
    if helm is None:
        import os

        if os.environ.get("REQUIRE_INTEGRATION"):
            pytest.fail("helm is not installed")
        pytest.skip("helm is not installed")
    files = []
    for number, content in enumerate(values):
        path = tmp_path / f"{number}.yaml"
        path.write_text(yaml.safe_dump(content))
        files.append(f"--values={path}")
    done = subprocess.run(
        [helm, "template", "r", str(CHART), "--kube-version=1.35.0", *files],
        capture_output=True,
        text=True,
        check=False,
    )
    assert (done.returncode != 0) is fails, done.stderr
    return done.stderr if fails else [doc for doc in yaml.safe_load_all(done.stdout) if doc]


def pods(documents: list[dict]) -> list[dict]:
    found = []
    for document in documents:
        spec = document.get("spec", {})
        spec = spec.get("jobTemplate", {}).get("spec", spec)
        if "template" in spec:
            found.append(spec["template"]["spec"])
    return found


def test_chart_with_everything(tmp_path):
    documents = render(
        tmp_path,
        API,
        {"api": {"enabled": True}, "existingSecrets": ["s"], "podLabels": {"team": "x"}},
    )
    assert sorted(document["kind"] for document in documents) == [
        "ConfigMap",
        "CronJob",
        "Deployment",
        "NetworkPolicy",
        "PodDisruptionBudget",
        "Service",
        "ServiceAccount",
    ]
    assert len(pods(documents)) == 2
    for pod in pods(documents):
        [container] = pod["containers"]
        assert pod["securityContext"]["runAsNonRoot"]
        assert container["securityContext"]["readOnlyRootFilesystem"]
        assert container["securityContext"]["capabilities"] == {"drop": ["ALL"]}
        assert container["envFrom"] == [{"secretRef": {"name": "s"}}]


def test_chart_configuration_is_what_certmesh_accepts(tmp_path):
    documents = render(tmp_path, API, {"config": {"venafi": {"read_timeout_seconds": 240}}})
    [config] = [item for item in documents if item["kind"] == "ConfigMap"]
    path = tmp_path / "certmesh.yaml"
    path.write_text(config["data"]["certmesh.yaml"])
    settings = load_settings(path, {})
    assert settings.venafi.read_timeout_seconds == 240
    assert settings.state.backend == "vault"


def test_chart_refuses_mistakes(tmp_path):
    assert "auth.issuer" in render(tmp_path, {"api": {"enabled": True}}, fails=True)
    assert "replica" in render(tmp_path, {"api": {"replica": 3}}, fails=True)


def test_chart_refuses_files_without_a_volume(tmp_path):
    files = {"config": {"output": {"destinations": ["filesystem"]}}}
    volume = {
        "volumes": [{"name": "data", "emptyDir": {}}],
        "volumeMounts": [{"name": "data", "mountPath": "/data"}],
    }
    assert "need a volume" in render(tmp_path, files, fails=True)
    assert render(tmp_path, files, volume)


def test_chart_refuses_a_run_longer_than_its_job(tmp_path):
    late = {"config": {"renewal": {"run_deadline_seconds": 3600}}}
    assert "activeDeadlineSeconds" in render(tmp_path, late, fails=True)


def test_chart_names_and_job_policy(tmp_path):
    documents = render(tmp_path, {"serviceAccount": {"name": "x"}, "nodeSelector": {"a": "b"}})
    [job] = [item for item in documents if item["kind"] == "CronJob"]
    assert len(job["metadata"]["name"]) <= 52
    [rule] = job["spec"]["jobTemplate"]["spec"]["podFailurePolicy"]["rules"]
    final = set(rule["onExitCodes"]["values"])
    assert final == {int(code) for code in Exit if code not in {0, 6, 8, 130, 143}}


def jobs(documents) -> dict[str, dict]:
    return {
        item["metadata"]["name"]: item["spec"] for item in documents if item["kind"] == "CronJob"
    }


def test_chart_gives_chosen_providers_a_job_of_their_own(tmp_path):
    enabled = {"config": {"providers": {"enabled": ["venafi", "vault-pki", "acm"]}}}
    own = {
        "schedule": "5 1 * * *",
        "activeDeadlineSeconds": 7200,
        "runDeadlineSeconds": 6900,
        "beforeExpiryDays": 20,
        "suspend": True,
        "env": [{"name": "A", "value": "b"}],
    }
    found = jobs(render(tmp_path, enabled, {"renew": {"providers": {"venafi": own}}}))
    assert set(found) == {"r-certmesh-renew-venafi", "r-certmesh-renew"}

    def container(name: str) -> dict:
        return found[name]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]

    venafi = container("r-certmesh-renew-venafi")
    assert venafi["args"] == ["renew", "--provider", "venafi"]
    environment = {item["name"]: item["value"] for item in venafi["env"]} | {}
    settings = load_settings(None, {k: v for k, v in environment.items() if "RENEWAL" in k})
    assert settings.renewal.run_deadline_seconds == 6900
    assert settings.renewal.before_expiry_days == 20
    assert found["r-certmesh-renew-venafi"]["suspend"] is True
    shared = container("r-certmesh-renew")
    assert shared["args"] == ["renew", "--provider", "vault-pki", "--provider", "acm"]
    assert found["r-certmesh-renew"]["suspend"] is False


def test_chart_leaves_no_provider_out_and_no_job_empty(tmp_path):
    one = {"config": {"providers": {"enabled": ["acm-pca"]}}}
    own = {"renew": {"providers": {"acm-pca": {}}}}
    assert list(jobs(render(tmp_path, one, own))) == ["r-certmesh-renew-acm-pca"]
    assert "config.providers.enabled" in render(tmp_path, own, fails=True)
    late = {"renew": {"providers": {"acm-pca": {"runDeadlineSeconds": 9999}}}}
    assert "above its run deadline" in render(tmp_path, one, late, fails=True)
    assert render(tmp_path, {"renew": {"providers": {"digicrt": {}}}}, fails=True)


def test_versions_agree():
    chart = yaml.safe_load((CHART / "Chart.yaml").read_text())
    project = (ROOT / "pyproject.toml").read_text()
    assert f'version = "{chart["version"]}"' in project
    assert chart["version"] == chart["appVersion"]
    for name in ("renew-task.json", "api-task.json"):
        assert f"certmesh:{chart['version']}" in (ECS / name).read_text()
