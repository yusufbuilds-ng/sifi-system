from unittest.mock import patch
from uuid import uuid4

from sifi.bridge import handle
from sifi.security import evaluate_action_request


def test_invalid_and_destructive_denied():
    assert evaluate_action_request().action == "block"
    for flag in [None, 0, "false", True]:
        assert evaluate_action_request(action="host.status", source="bridge", args={}, destructive=flag,
                                       allowlisted=True, confirmed_destructive=True, human_override=True,
                                       editor_approved=True, allow_destructive=True).action == "block"


def test_bridge_requires_server_context():
    tenant, user, approval = (str(uuid4()) for _ in range(3))
    sender = f"web:{tenant}:{user}"
    request = dict(tenant_id=tenant, user_id=user, sender_id=sender, approval_id=approval,
                   action="host.status", args={}, destructive=False)
    with patch.dict("os.environ", {"SIFI_BRIDGE_TENANT_ID":tenant,"SIFI_ALLOWED_SENDER_IDS":sender,
                                   "SIFI_APPROVAL_ID":approval}), patch("sifi.tools.host.HostClient.get_status",return_value={}) as host:
        for bad in [dict(destructive=True),dict(approval_id=str(uuid4())),dict(args=None),dict(action="host.action.restart")]:
            assert handle({**request, **bad})["status"] == "blocked"
        host.assert_not_called()
        assert handle(request)["ok"]
        host.assert_called_once()
