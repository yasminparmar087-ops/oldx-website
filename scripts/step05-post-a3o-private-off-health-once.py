#!/usr/bin/env python3
"""One owner-approved, private OFF Gateway health attempt. Never replay."""

import copy
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import signal
import ssl
import stat
import subprocess
import sys
import time

PROJECT = "oldx-staging"
NUMBER = "38472235077"
REGION = "asia-south1"
SDK = "/root/oldx-tools/native-gcloud-594.0.1/google-cloud-sdk/bin/gcloud"
SDK_CONFIG = "/root/oldx-tools/oldx-h1b-g2-20261126-cloudsdk-config"
OWNER = "yasminparmar087@gmail.com"
SERVICE = "oldx-c2-gateway-h2ah"
WORKFLOW = "oldx-step05-post-a3o-gateway-off-health"
CALLER = f"oldx-c2-web-mediator@{PROJECT}.iam.gserviceaccount.com"
MEMBER = "serviceAccount:" + CALLER
ROLE = "roles/run.invoker"
GATEWAY_SA = f"oldx-c2-private-gateway@{PROJECT}.iam.gserviceaccount.com"
IMAGE = (f"{REGION}-docker.pkg.dev/{PROJECT}/oldx-staging-images/oldx-c2-gateway-h2ah"
         "@sha256:ca9dbf5fa1b27507ca5ad4110e7e3f3ad11000346c00fe502c5644d0afb55478")
LOCATION = f"projects/{PROJECT}/locations/{REGION}"
NUMERIC_LOCATION = f"projects/{NUMBER}/locations/{REGION}"
SERVICE_NAME = LOCATION + "/services/" + SERVICE
WF_NAME = LOCATION + "/workflows/" + WORKFLOW
OLD_WF_NAME = LOCATION + "/workflows/oldx-step05-a3e-one-gateway-off-health-20261203"
A3I_RECEIPT = "/root/.oldx-step05-a3i-correct-terminal-condition-readonly-once-20261203.json"
MARKER = "/root/.oldx-step05-post-a3o-private-off-health-once-20261203"
JOURNAL = MARKER + ".jsonl"
APPROVAL = "--owner-approved-one-post-a3o-private-off-health"
EXCLUSIVE = "--exclusive-workflow-and-gateway-policy-window"
RUN_HOST = "run.googleapis.com"
WF_HOST = "workflows.googleapis.com"
EXEC_HOST = "workflowexecutions.googleapis.com"
IAM_HOST = "iam.googleapis.com"
SERVICE_PATH = "/v2/" + SERVICE_NAME
POLICY_PATH = SERVICE_PATH + ":getIamPolicy?options.requestedPolicyVersion=3"
SET_PATH = SERVICE_PATH + ":setIamPolicy"
WF_PATH = "/v1/" + WF_NAME
CREATE_PATH = f"/v1/{LOCATION}/workflows?workflowId={WORKFLOW}"
EXEC_PATH = WF_PATH + "/executions"
MAX_RESPONSE = 256 * 1024
MAX_JOURNAL_EVENT = 512 * 1024
TOTAL_SECONDS = 1200
CLEANUP_SECONDS = 180
PROPAGATION_SECONDS = 480
GRANT_SECONDS = 1140
MAX_CLOCK_SKEW = 30
MIN_EXPIRY_SECONDS = 300
POLL_SECONDS = 5
MAX_CALL_SECONDS = 10
OP_SECONDS = 70
EXEC_SECONDS = 130
MAX_TARGET_READS = 11
TERMINAL = ("SUCCEEDED", "FAILED", "CANCELLED")


class Stop(Exception):
    """Only constant diagnostic labels are used as messages."""


def require(condition, label):
    if not condition:
        raise Stop(label)


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def invalid_constant(_):
    raise ValueError


def decode(data):
    return json.loads(data, object_pairs_hook=unique_object, parse_constant=invalid_constant)


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def fsync_parent(path):
    fd = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def claim_marker(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_parent(path)


class Journal:
    def __init__(self, path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        self.file = os.fdopen(fd, "wb")
        try:
            fsync_parent(path)
        except BaseException:
            self.file.close()
            raise

    def record(self, event, **details):
        try:
            data = encode({"event": event, **details}) + b"\n"
            require(len(data) <= MAX_JOURNAL_EVENT, "JOURNAL_EVENT_TOO_LARGE")
            self.file.write(data)
            self.file.flush()
            os.fsync(self.file.fileno())
        except (OSError, ValueError, RecursionError) as exc:
            raise Stop("JOURNAL_UNAVAILABLE") from exc

    def close(self):
        self.file.close()


def read_inventory(path):
    # Only the previous readiness receipt is opened by the owner-run CLI.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        before = os.fstat(source.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == 0
                and stat.S_IMODE(before.st_mode) == 0o600
                and 0 < before.st_size <= MAX_RESPONSE, "INVENTORY_FILE_INVALID")
        data = source.read(MAX_RESPONSE + 1)
        after = os.fstat(source.fileno())
    require(len(data) == before.st_size == after.st_size
            and before.st_mtime_ns == after.st_mtime_ns
            and before.st_ctime_ns == after.st_ctime_ns, "INVENTORY_FILE_CHANGED")
    item = decode(data)
    require(isinstance(item, dict)
            and item.get("schema") == "bajuto.step05.a3i.terminal-condition-remainder-readonly.v1"
            and item.get("project") == PROJECT and item.get("region") == REGION
            and item.get("gatewayName") == SERVICE_NAME and item.get("workflowName") == OLD_WF_NAME
            and item.get("caller") == CALLER
            and item.get("status") == "READONLY_PREFLIGHT_PASS_NO_IAM_OR_WORKFLOW_WRITES"
            and item.get("workflowNameCheck") == "404_NOT_FOUND_OR_NOT_VISIBLE"
            and type(item.get("cloudGETs")) is int and item["cloudGETs"] == 3
            and type(item.get("cloudWrites")) is int and item["cloudWrites"] == 0
            and item.get("productEnabled") is False and item.get("productionEnabled") is False,
            "INVENTORY_SCOPE_INVALID")
    return gateway_identity(item.get("gatewayUid"), item.get("gatewayGeneration"),
                            item.get("gatewayLatestReadyRevision"), item.get("gatewayUri"))


def scoped_revision(value):
    if isinstance(value, str):
        for name in scoped_names(SERVICE_NAME):
            prefix = name + "/revisions/"
            if value.startswith(prefix):
                value = value.removeprefix(prefix)
                break
        if re.fullmatch(SERVICE + r"-[a-z0-9-]{1,45}", value):
            return value
    return None


def gateway_identity(uid, generation, revision, uri):
    revision = scoped_revision(revision)
    if isinstance(uri, str):
        uri = uri.removesuffix("/")
    require(isinstance(uid, str) and re.fullmatch(r"[A-Za-z0-9-]{1,100}", uid)
            and type(generation) in (str, int) and re.fullmatch(r"[1-9][0-9]{0,18}", str(generation))
            and revision is not None
            and isinstance(uri, str) and len(uri) <= 230
            and re.fullmatch(r"https://" + SERVICE + r"-[a-z0-9-]+(?:\.[a-z0-9-]+)*\.run\.app", uri),
            "GATEWAY_IDENTITY_INVALID")
    return uid, str(generation), revision, uri


def scoped_names(name):
    return name, name.replace(LOCATION, NUMERIC_LOCATION, 1)


def gateway_snapshot(service, inventory):
    identity = gateway_identity(service.get("uid"), service.get("generation"),
                                service.get("latestReadyRevision"), service.get("uri"))
    _, generation, revision, _ = identity
    require(identity == inventory and service.get("name") in scoped_names(SERVICE_NAME)
            and service.get("ingress") == "INGRESS_TRAFFIC_INTERNAL_ONLY"
            and all(service.get(field, False) is False for field in
                    ("invokerIamDisabled", "defaultUriDisabled", "reconciling", "iapEnabled"))
            and not service.get("deleteTime")
            and str(service.get("observedGeneration")) == generation
            and scoped_revision(service.get("latestCreatedRevision")) == revision,
            "GATEWAY_DRIFT_OR_NOT_PRIVATE")
    ready = service.get("terminalCondition")
    traffic = service.get("trafficStatuses")
    require(isinstance(ready, dict) and ready.get("type") == "Ready"
            and ready.get("state") == "CONDITION_SUCCEEDED"
            and isinstance(traffic, list) and len(traffic) == 1
            and isinstance(traffic[0], dict) and scoped_revision(traffic[0].get("revision")) == revision
            and type(traffic[0].get("percent")) is int and traffic[0]["percent"] == 100
            and not traffic[0].get("tag"), "GATEWAY_TRAFFIC_NOT_PINNED")
    template = service.get("template")
    require(isinstance(template, dict) and template.get("serviceAccount") == GATEWAY_SA
            and not template.get("volumes"), "GATEWAY_TEMPLATE_INVALID")
    containers = template.get("containers")
    require(isinstance(containers, list) and len(containers) == 1
            and isinstance(containers[0], dict), "GATEWAY_CONTAINER_INVALID")
    container = containers[0]
    require(container.get("image") == IMAGE and not container.get("volumeMounts")
            and container.get("command") == ["/nodejs/bin/node"]
            and container.get("args") == ["functions/staging-marketplace/four-role/gateway.mjs"]
            and container.get("env") == [{"name": "OLDX_H2AH_ENABLED", "value": "false"}]
            and container.get("ports") in ([{"containerPort": 8080}],
                                          [{"containerPort": 8080, "name": "http1"}]),
            "GATEWAY_IMAGE_OR_OFF_DRIFT")
    vpc = template.get("vpcAccess")
    require(isinstance(vpc, dict) and vpc.get("egress") == "ALL_TRAFFIC"
            and not vpc.get("connector"), "GATEWAY_VPC_DRIFT")
    interfaces = vpc.get("networkInterfaces")
    require(isinstance(interfaces, list) and len(interfaces) == 1
            and isinstance(interfaces[0], dict), "GATEWAY_VPC_DRIFT")
    network = "oldx-c2-staging-private-vpc"
    subnet = "oldx-c2-staging-asia-south1"
    require(interfaces[0].get("network") in (network, f"projects/{PROJECT}/global/networks/{network}")
            and interfaces[0].get("subnetwork") in
            (subnet, f"projects/{PROJECT}/regions/{REGION}/subnetworks/{subnet}"),
            "GATEWAY_VPC_DRIFT")
    return service


def policy_contents(policy):
    require(isinstance(policy.get("etag"), str) and bool(policy["etag"])
            and type(policy.get("version", 1)) is int and policy.get("version", 1) in (1, 3)
            and not (policy.keys() - {"etag", "version", "bindings", "auditConfigs"}),
            "IAM_POLICY_SHAPE_INVALID")
    bindings = policy.get("bindings", [])
    require(isinstance(bindings, list), "IAM_BINDINGS_INVALID")
    normalized = []
    for binding in bindings:
        require(isinstance(binding, dict) and not (binding.keys() - {"role", "members", "condition"})
                and isinstance(binding.get("role"), str), "IAM_BINDING_INVALID")
        members = binding.get("members")
        require(isinstance(members, list) and members
                and all(isinstance(member, str) and member not in ("allUsers", "allAuthenticatedUsers")
                        for member in members)
                and len(set(members)) == len(members), "IAM_MEMBERS_INVALID_OR_PUBLIC")
        item = {**binding, "members": sorted(members)}
        if "condition" in item:
            condition = item["condition"]
            require(policy.get("version") == 3 and isinstance(condition, dict)
                    and isinstance(condition.get("expression"), str) and bool(condition["expression"]),
                    "IAM_CONDITION_INVALID")
        require("_withcond_" not in item["role"], "IAM_CONDITION_REDACTED")
        normalized.append(item)
    normalized.sort(key=lambda item: json.dumps(item, sort_keys=True))
    require(len({json.dumps(item, sort_keys=True) for item in normalized}) == len(normalized),
            "IAM_BINDINGS_DUPLICATE")
    return normalized, policy.get("auditConfigs", [])


def direct_invoker(policy):
    bindings, _ = policy_contents(policy)
    own = [binding for binding in bindings if MEMBER in binding["members"]]
    require(len(own) <= 1 and all(binding["role"] == ROLE and "condition" not in binding
                                  for binding in own), "IAM_EXISTING_CALLER_BINDING_UNEXPECTED")
    return bool(own)


def same_policy(left, right, *, etag):
    return (policy_contents(left) == policy_contents(right)
            and (not etag or left["etag"] == right["etag"]))


def temporary_condition(uri, expiry, owner_tag):
    host = uri.removeprefix("https://")
    timestamp = datetime.fromtimestamp(expiry, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "title": "post-a3o-health-" + owner_tag,
        "expression": (f"request.host == '{host}' && request.path == '/healthz'"
                       f" && request.time < timestamp('{timestamp}')"),
    }


def workflow_source(root):
    return f"""main:
  steps:
    - offGatewayHealth:
        call: http.get
        args:
          url: "{root}/healthz"
          auth:
            type: OIDC
            audience: "{root}"
          timeout: 20
        result: response
    - selectHealth:
        assign:
          - health:
              code: ${{response.code}}
              body: ${{response.body}}
    - returnHealth:
        return: ${{health}}
"""


def operation_name(value):
    require(isinstance(value, str) and any(re.fullmatch(
        re.escape(prefix) + r"/operations/[A-Za-z0-9-]{1,120}", value)
        for prefix in (LOCATION, NUMERIC_LOCATION)), "OPERATION_ID_OUT_OF_SCOPE")
    return value


def valid_execution_name(value):
    return isinstance(value, str) and any(re.fullmatch(
        re.escape(prefix) + r"/executions/[A-Za-z0-9-]{1,120}", value)
        for prefix in scoped_names(WF_NAME))


def terminal_summary(execution):
    state = execution["state"]
    field = "result" if state == "SUCCEEDED" else "error"
    raw = execution.get(field)
    # An observed terminal state is durable even when its required envelope is absent.
    complete = isinstance(raw, str) if state == "SUCCEEDED" else isinstance(raw, dict) and bool(raw)
    data = None
    try:
        text = raw if state == "SUCCEEDED" else raw.get("payload") if isinstance(raw, dict) else None
        if isinstance(text, str):
            data = decode(text)
    except (ValueError, RecursionError):
        pass
    status = None
    category = "UNKNOWN"
    passed = False
    if isinstance(data, dict):
        code = data.get("code")
        if state == "SUCCEEDED" or (isinstance(data.get("tags"), list) and "HttpError" in data["tags"]):
            if type(code) is int and 100 <= code <= 599:
                status = code
        if state == "SUCCEEDED":
            body = data.get("body")
            passed = (status == 200 and isinstance(body, dict)
                      and body.keys() == {"ok", "role", "state", "productReady"}
                      and body.get("ok") is True and body.get("role") == "gateway"
                      and body.get("state") == "OFF" and body.get("productReady") is False)
            category = "OFF_HEALTH" if passed else "UNEXPECTED_HEALTH_RESPONSE"
        elif status is not None:
            category = "HTTP_ERROR"
        elif isinstance(data.get("tags"), list):
            for tag, label in (("TimeoutError", "WORKFLOW_TIMEOUT"),
                               ("ConnectionFailedError", "CONNECTION_FAILED"),
                               ("ConnectionError", "CONNECTION_ERROR")):
                if tag in data["tags"]:
                    category = label
                    break
    return complete, passed, category, status


def verify_lint_clock(date, condition):
    require(isinstance(date, str), "IAM_LINT_SERVER_CLOCK_UNAVAILABLE")
    server_time = parsedate_to_datetime(date)
    require(server_time.tzinfo is not None
            and abs(time.time() - server_time.timestamp()) <= MAX_CLOCK_SKEW,
            "IAM_LINT_SERVER_CLOCK_UNAVAILABLE")
    expiry = re.search(r"timestamp\('([0-9T:Z-]+)'\)$", condition["expression"])
    require(expiry is not None, "IAM_CONDITION_EXPIRY_INVALID")
    expiry_time = datetime.fromisoformat(expiry.group(1).replace("Z", "+00:00"))
    require(0 < (expiry_time - server_time).total_seconds() <= 1200,
            "IAM_CONDITION_EXPIRY_INVALID")


def deadline_alarm(_signum, _frame):
    raise TimeoutError


class Transport:
    def __init__(self, token):
        self.token = token
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.load_default_certs()

    def __call__(self, method, host, path, body, timeout):
        # One connection and one request. The alarm bounds DNS and slow streaming as well.
        old_handler = signal.signal(signal.SIGALRM, deadline_alarm)
        connection = None
        try:
            signal.setitimer(signal.ITIMER_REAL, timeout)
            connection = http.client.HTTPSConnection(host, timeout=timeout, context=self.context)
            connection.request(method, path, body=encode(body) if body is not None else None,
                               headers={"Authorization": "Bearer " + self.token,
                                        "Accept": "application/json",
                                        "Content-Type": "application/json"})
            with connection.getresponse() as response:
                if response.status != 200:
                    return response.status, {}
                if host == IAM_HOST:
                    # Bind the exact linted expiry to an authenticated server clock.
                    verify_lint_clock(response.getheader("Date"), body["condition"])
                data = response.read(MAX_RESPONSE + 1)
                require(len(data) <= MAX_RESPONSE, "API_RESPONSE_TOO_LARGE")
            payload = decode(data)
            require(isinstance(payload, dict), "API_RESPONSE_SHAPE_INVALID")
            return response.status, payload
        except (OSError, ValueError, OverflowError, RecursionError, http.client.HTTPException) as exc:
            raise Stop("API_TRANSPORT_OR_RESPONSE_UNCERTAIN") from exc
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old_handler)
            if connection is not None:
                connection.close()


class Attempt:
    def __init__(self, transport, journal, inventory, *, clock=time.monotonic,
                 wall=time.time, sleep=time.sleep, owner_tag=None):
        self.transport = transport
        self.journal = journal
        self.inventory = inventory
        self.clock, self.wall, self.sleep = clock, wall, sleep
        self.owner_tag = owner_tag or secrets.token_hex(16)
        self.root = inventory[3]
        self.source = workflow_source(self.root)
        self.labels = {"bajuto": "post-a3o-health", "attempt": self.owner_tag}
        self.deadline = clock() + TOTAL_SECONDS
        self.forward = self.deadline - CLEANUP_SECONDS
        self.target_reads = 0
        self.workflow_attempted = self.grant_attempted = self.execution_attempted = False
        self.workflow_deleted = self.grant_removed = False
        self.workflow_identity = self.owned_policy = self.original_policy = None
        self.evidence = "NOT_CAPTURED"
        self.health = "NOT_PROVED"
        self.failure_class = "NONE_OBSERVED"
        self.http_status = None

    def budget(self, deadline, needed=1):
        require(deadline - self.clock() >= needed, "DEADLINE_OR_STAGE_BUDGET_EXHAUSTED")

    def request(self, method, host, path, deadline, *, body=None, allowed=(200,), target=False):
        self.budget(deadline)
        if target:
            require(self.target_reads < MAX_TARGET_READS, "TARGET_READ_BUDGET_EXHAUSTED")
            self.target_reads += 1
        timeout = min(MAX_CALL_SECONDS, deadline - self.clock())
        require(timeout > 0, "DEADLINE_OR_STAGE_BUDGET_EXHAUSTED")
        status, response = self.transport(method, host, path, body, timeout)
        if status not in allowed:
            self.journal.record("API_HTTP_REJECTED", method=method, status=status)
            raise Stop("API_HTTP_UNACCEPTED")
        return status, response

    def target(self, host, path, deadline, allowed=(200,)):
        return self.request("GET", host, path, deadline, allowed=allowed, target=True)

    def policy(self, deadline):
        _, value = self.target(RUN_HOST, POLICY_PATH, deadline)
        policy_contents(value)
        return value

    def workflow(self, deadline):
        _, value = self.target(WF_HOST, WF_PATH, deadline)
        return self.verify_workflow(value)

    def verify_workflow(self, value):
        revision = value.get("revisionId")
        create_time = value.get("createTime")
        service_account = value.get("serviceAccount")
        require(value.get("name") in scoped_names(WF_NAME)
                and service_account in (CALLER, *(f"projects/{p}/serviceAccounts/{CALLER}"
                                                  for p in (PROJECT, NUMBER, "-")))
                and value.get("sourceContents") == self.source
                and value.get("labels") == self.labels and value.get("state") == "ACTIVE"
                and value.get("callLogLevel") == "LOG_NONE"
                and value.get("executionHistoryLevel") == "EXECUTION_HISTORY_BASIC"
                and not value.get("userEnvVars") and not value.get("cryptoKeyName")
                and isinstance(revision, str) and re.fullmatch(r"[A-Za-z0-9-]{1,100}", revision)
                and isinstance(create_time, str) and bool(create_time), "WORKFLOW_IDENTITY_OR_SOURCE_DRIFT")
        return revision, create_time

    def poll_operation(self, response, deadline, kind):
        name = operation_name(response.get("name"))
        self.journal.record(kind + "_OPERATION_ACK", operation=name)
        for index in range(13):
            require(response.get("name") == name, "OPERATION_ID_CHANGED")
            done = response.get("done", False)
            require(type(done) is bool and "error" not in response, "WORKFLOW_OPERATION_FAILED_OR_INVALID")
            if done:
                result = response.get("response", {} if kind == "WORKFLOW_DELETE" else None)
                require(isinstance(result, dict), "WORKFLOW_OPERATION_RESPONSE_INVALID")
                return result
            if index < 12:
                self.pause(deadline, POLL_SECONDS)
                _, response = self.request("GET", WF_HOST, "/v1/" + name, deadline)
        raise Stop("WORKFLOW_OPERATION_PENDING")

    def pause(self, deadline, seconds):
        self.budget(deadline, seconds + 1)
        self.sleep(seconds)

    def preflight(self):
        _, gateway = self.target(RUN_HOST, SERVICE_PATH, self.forward)
        gateway_snapshot(gateway, self.inventory)
        policy = self.policy(self.forward)
        invoker = direct_invoker(policy)
        status, _ = self.target(WF_HOST, WF_PATH, self.forward, allowed=(200, 404))
        require(status == 404, "WORKFLOW_NAME_OCCUPIED")
        self.original_policy = policy
        self.journal.record("PREFLIGHT_VERIFIED", gateway=self.inventory, policy=policy,
                            existingInvoker=invoker)
        return gateway, invoker

    def lint(self, condition):
        _, result = self.request("POST", IAM_HOST, "/v1/iamPolicies:lintPolicy", self.forward,
                                 body={"fullResourceName": "//run.googleapis.com/" + SERVICE_NAME,
                                       "condition": condition})
        require(result in ({}, {"lintResults": []}), "IAM_EXACT_CONDITION_LINT_NOT_CLEAR")
        self.journal.record("IAM_EXACT_CONDITION_LINT_CLEAR", condition=condition)

    def create_workflow(self):
        stage = min(self.forward, self.clock() + OP_SECONDS)
        self.budget(self.forward, OP_SECONDS + MAX_CALL_SECONDS)
        self.journal.record("WORKFLOW_CREATE_INTENT", name=WF_NAME, labels=self.labels,
                            source=self.source, caller=CALLER)
        self.workflow_attempted = True
        _, created = self.request("POST", WF_HOST, CREATE_PATH, stage, body={
            "serviceAccount": CALLER, "sourceContents": self.source,
            "labels": self.labels, "callLogLevel": "LOG_NONE",
            "executionHistoryLevel": "EXECUTION_HISTORY_BASIC",
        })
        result = self.poll_operation(created, stage, "WORKFLOW_CREATE")
        require(result.get("name") in scoped_names(WF_NAME), "WORKFLOW_CREATE_RESULT_OUT_OF_SCOPE")
        self.workflow_identity = self.workflow(self.forward)
        self.journal.record("WORKFLOW_OWNERSHIP_VERIFIED", identity=self.workflow_identity)

    def grant(self, condition, expiry, safe_expiry):
        self.budget(self.forward, PROPAGATION_SECONDS + EXEC_SECONDS + 4 * MAX_CALL_SECONDS)
        minimum = MIN_EXPIRY_SECONDS + PROPAGATION_SECONDS + MAX_CALL_SECONDS
        require(minimum <= expiry - self.wall() <= 1200 and safe_expiry - self.clock() >= minimum,
                "IAM_CONDITION_EXPIRY_INSUFFICIENT")
        desired = copy.deepcopy(self.original_policy)
        desired["version"] = 3
        desired.setdefault("bindings", []).append({"role": ROLE, "members": [MEMBER],
                                                   "condition": condition})
        self.journal.record("IAM_GRANT_INTENT", expectedPolicy=desired)
        self.grant_attempted = True
        _, changed = self.request("POST", RUN_HOST, SET_PATH, self.forward, body={"policy": desired})
        # A successful status alone does not identify the policy as ours.
        require(changed.get("version") == 3 and same_policy(changed, desired, etag=False)
                and changed["etag"] != self.original_policy["etag"], "IAM_GRANT_ACK_UNVERIFIED")
        self.owned_policy = changed
        acknowledged = self.clock()
        self.journal.record("IAM_GRANT_VERIFIED", policy=changed, expiry=expiry)
        until = acknowledged + PROPAGATION_SECONDS
        while self.clock() < until:
            self.pause(self.forward, until - self.clock())

    def execution(self, expiry, safe_expiry):
        stage = min(self.forward, self.clock() + EXEC_SECONDS)
        self.budget(self.forward, EXEC_SECONDS)
        self.journal.record("EXECUTION_CREATE_INTENT", workflow=WF_NAME, revision=self.workflow_identity[0])
        if expiry is not None:
            require(MIN_EXPIRY_SECONDS <= expiry - self.wall() <= 1200
                    and safe_expiry - self.clock() >= MIN_EXPIRY_SECONDS,
                    "IAM_CONDITION_EXPIRY_INSUFFICIENT")
        self.execution_attempted = True
        _, created = self.request("POST", EXEC_HOST, EXEC_PATH, stage, body={
            "callLogLevel": "LOG_NONE", "executionHistoryLevel": "EXECUTION_HISTORY_BASIC",
            "disableConcurrencyQuotaOverflowBuffering": True,
        })
        name = created.get("name")
        require(valid_execution_name(name), "EXECUTION_ACK_OUT_OF_SCOPE")
        self.journal.record("EXECUTION_CREATE_ACK", execution=created)
        require(created.get("workflowRevisionId", self.workflow_identity[0]) == self.workflow_identity[0],
                "EXECUTION_REVISION_CHANGED")
        # Use the exact acknowledged execution resource for terminal evidence, including
        # when executions.create appeared to return a terminal representation.
        for index in range(24):
            if index:
                self.pause(stage, POLL_SECONDS)
            _, response = self.request("GET", EXEC_HOST, "/v1/" + name, stage)
            require(response.get("name") == name
                    and response.get("workflowRevisionId") == self.workflow_identity[0],
                    "EXECUTION_IDENTITY_OR_REVISION_CHANGED")
            state = response.get("state")
            if state in TERMINAL:
                complete, passed, category, status = terminal_summary(response)
                self.journal.record("EXECUTION_TERMINAL_EVIDENCE", execution=response,
                                    complete=complete, category=category, httpStatus=status)
                self.evidence = "SAVED" if complete else "INCOMPLETE"
                self.health = "PASS" if passed else "NOT_PASS"
                self.failure_class, self.http_status = category, status
                return
            require(state in ("ACTIVE", "QUEUED"), "EXECUTION_STATE_UNKNOWN")
        raise Stop("EXECUTION_PENDING")

    def forward_work(self):
        gateway, invoker = self.preflight()
        if not invoker:
            self.budget(self.forward, OP_SECONDS + PROPAGATION_SECONDS + EXEC_SECONDS
                        + 6 * MAX_CALL_SECONDS)
            expiry = int(self.wall()) + GRANT_SECONDS
            safe_expiry = self.clock() + GRANT_SECONDS - MAX_CLOCK_SKEW - 1
            condition = temporary_condition(self.root, expiry, self.owner_tag)
            self.lint(condition)
        self.create_workflow()
        if not invoker:
            self.grant(condition, expiry, safe_expiry)
        self.budget(self.forward, EXEC_SECONDS + 3 * MAX_CALL_SECONDS)
        _, fresh_gateway = self.target(RUN_HOST, SERVICE_PATH, self.forward)
        require(gateway_snapshot(fresh_gateway, self.inventory) == gateway, "GATEWAY_CHANGED_BEFORE_EXECUTION")
        require(self.workflow(self.forward) == self.workflow_identity, "WORKFLOW_CHANGED_BEFORE_EXECUTION")
        expected = self.original_policy if invoker else self.owned_policy
        require(same_policy(self.policy(self.forward), expected, etag=True), "IAM_CHANGED_BEFORE_EXECUTION")
        if invoker:
            self.execution(None, None)
        else:
            self.execution(expiry, safe_expiry)

    def remove_grant(self):
        stage = min(self.deadline, self.clock() + 3 * MAX_CALL_SECONDS + 5)
        current = self.policy(stage)
        require(same_policy(current, self.owned_policy, etag=True), "IAM_CHANGED_BEFORE_CLEANUP")
        # Use the latest proven ETag and preserve the complete original bindings.
        restored = {**self.original_policy, "etag": current["etag"], "version": 3}
        self.journal.record("IAM_REMOVE_INTENT", expectedPolicy=restored)
        _, answer = self.request("POST", RUN_HOST, SET_PATH, stage, body={"policy": restored})
        require(same_policy(answer, self.original_policy, etag=False)
                and answer["etag"] != current["etag"], "IAM_REMOVAL_ACK_UNVERIFIED")
        require(same_policy(self.policy(stage), answer, etag=True), "IAM_REMOVAL_READBACK_UNVERIFIED")
        self.grant_removed = True
        self.journal.record("IAM_REMOVAL_VERIFIED")

    def delete_workflow(self):
        stage = min(self.deadline, self.clock() + OP_SECONDS + 2 * MAX_CALL_SECONDS)
        require(self.workflow(stage) == self.workflow_identity, "WORKFLOW_CHANGED_BEFORE_CLEANUP")
        self.journal.record("WORKFLOW_DELETE_INTENT", identity=self.workflow_identity)
        _, response = self.request("DELETE", WF_HOST, WF_PATH, stage)
        result = self.poll_operation(response, stage, "WORKFLOW_DELETE")
        require(result in ({}, {"@type": "type.googleapis.com/google.protobuf.Empty"}),
                "WORKFLOW_DELETE_OPERATION_RESPONSE_INVALID")
        status, _ = self.target(WF_HOST, WF_PATH, stage, allowed=(200, 404))
        require(status == 404, "WORKFLOW_ABSENCE_UNVERIFIED")
        self.workflow_deleted = True
        self.journal.record("WORKFLOW_DELETION_VERIFIED")

    def cleanup(self):
        if self.grant_attempted:
            require(self.owned_policy is not None, "IAM_GRANT_OWNERSHIP_UNCERTAIN")
            self.remove_grant()
        if self.workflow_attempted:
            require(self.workflow_identity is not None, "WORKFLOW_OWNERSHIP_UNCERTAIN")
            require(not self.execution_attempted or self.evidence == "SAVED",
                    "EXECUTION_OR_EVIDENCE_UNCERTAIN")
            self.delete_workflow()

    def run(self):
        forward_stop = "NONE"
        cleanup_stop = "NONE"
        try:
            self.forward_work()
        except Stop as exc:
            forward_stop = str(exc)
        except KeyboardInterrupt:
            forward_stop = "INTERRUPTED"
        try:
            self.cleanup()
        except Stop as exc:
            cleanup_stop = str(exc)
        except KeyboardInterrupt:
            cleanup_stop = "INTERRUPTED"
        return forward_stop, cleanup_stop

    def summary(self, forward_stop, cleanup_stop):
        return [
            "POST_A3O_HEALTH=" + self.health,
            "POST_A3O_EVIDENCE=" + self.evidence,
            "POST_A3O_OUTCOME_CLASS=" + self.failure_class,
            "POST_A3O_HTTP_STATUS=" + (str(self.http_status) if self.http_status is not None else "UNKNOWN"),
            "POST_A3O_IAM_CLEANUP=" + ("VERIFIED" if self.grant_removed else
                                      "PENDING" if self.grant_attempted else "NOT_REQUIRED"),
            "POST_A3O_WORKFLOW_CLEANUP=" + ("VERIFIED" if self.workflow_deleted else
                                           "PENDING" if self.workflow_attempted else "NOT_REQUIRED"),
            "POST_A3O_FORWARD_STOP=" + forward_stop,
            "POST_A3O_CLEANUP_STOP=" + cleanup_stop,
        ]


def access_token():
    require(Path(SDK).is_file() and os.access(SDK, os.X_OK) and Path(SDK_CONFIG).is_dir(),
            "NATIVE_SDK_OWNER_AUTH_UNAVAILABLE")
    try:
        result = subprocess.run(
            [SDK, "--quiet", f"--project={PROJECT}", f"--account={OWNER}",
             "auth", "print-access-token", "--scopes=https://www.googleapis.com/auth/cloud-platform"],
            # An explicit scope selects the SDK's non-caching path for the returned access token.
            env={
                "HOME": "/root",
                "PATH": "/usr/bin:/bin",
                "CLOUDSDK_CONFIG": SDK_CONFIG,
                "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE": "",
                "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE": "",
                "CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT": "",
                "CLOUDSDK_CORE_CHECK_GCE_METADATA": "false",
                "CLOUDSDK_CORE_DISABLE_FILE_LOGGING": "true",
                "CLOUDSDK_CORE_DISABLE_PROMPTS": "true",
                "CLOUDSDK_CORE_DISABLE_USAGE_REPORTING": "true",
                "CLOUDSDK_CORE_LOG_HTTP": "false",
                "CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK": "true",
            },
            shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=45, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise Stop("NATIVE_SDK_OWNER_AUTH_UNAVAILABLE") from None
    token = result.stdout.removesuffix(b"\n")
    require(result.returncode == 0 and re.fullmatch(rb"[A-Za-z0-9._~+/-]{20,8192}={0,2}", token),
            "NATIVE_SDK_OWNER_AUTH_UNAVAILABLE")
    return token.decode("ascii")


def main():
    if os.geteuid() != 0 or sys.argv[1:] != [APPROVAL, EXCLUSIVE]:
        print("POST_A3O_STOP=ROOT_APPROVAL_AND_EXCLUSIVE_WINDOW_REQUIRED")
        return 1
    os.umask(0o077)
    try:
        require(not os.path.lexists(MARKER) and not os.path.lexists(JOURNAL),
                "ONE_SHOT_ALREADY_CONSUMED_OR_JOURNAL_EXISTS")
        inventory = read_inventory(A3I_RECEIPT)
        transport = Transport(access_token())
        claim_marker(MARKER)
        journal = Journal(JOURNAL)
    except Stop as exc:
        print("POST_A3O_STOP=" + str(exc))
        return 1
    except (OSError, ValueError, RecursionError, KeyboardInterrupt):
        print("POST_A3O_STOP=LOCAL_PREFLIGHT_OR_MARKER_UNAVAILABLE")
        return 1

    print("POST_A3O_ONE_SHOT_MARKER=CONSUMED", flush=True)
    try:
        attempt = Attempt(transport, journal, inventory)
        journal.record("ATTEMPT_OPEN", workflow=WF_NAME, schema="oldx.post-a3o.health.v1")
        forward_stop, cleanup_stop = attempt.run()
        rows = attempt.summary(forward_stop, cleanup_stop)
        journal.record("ATTEMPT_SUMMARY", summary=rows)
    except (Stop, OSError, ValueError, RecursionError, KeyboardInterrupt):
        rows = None
    try:
        journal.close()
    except (OSError, KeyboardInterrupt):
        rows = None
    if rows is None:
        print("POST_A3O_STOP=LOCAL_JOURNAL_OR_RUN_INCOMPLETE")
        return 1
    print("\n".join(rows))
    return 0 if attempt.health == "PASS" and forward_stop == cleanup_stop == "NONE" else 1


if __name__ == "__main__":
    sys.exit(main())
