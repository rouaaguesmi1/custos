from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.investigations.report import build_report
from app.models import Evidence, Incident, Investigation, ResponseAction
from app.utils.audit import record
from app.utils.bus import bus
from app.utils.common import utcnow

# CUSTOS never changes a system by itself: an approved action is recorded with the exact steps to apply it.
RUNBOOKS = {
    "block_ip": "Approved. Apply in an administrator PowerShell: New-NetFirewallRule -DisplayName 'CUSTOS block {target}' -Direction Inbound -RemoteAddress {target} -Action Block; New-NetFirewallRule -DisplayName 'CUSTOS block {target} out' -Direction Outbound -RemoteAddress {target} -Action Block",
    "isolate_host": "Approved. Disconnect {target} from the network (unplug the cable, turn off Wi-Fi) or use your endpoint protection's isolate feature, then investigate before reconnecting.",
    "revoke_sessions": "Approved. Sign {name} out everywhere: on Windows run 'quser' then 'logoff <session id>'; for a Microsoft or Google account use 'Sign out of all sessions' in its security settings.",
    "reset_credentials": "Approved. Reset the password for {name}: in an administrator prompt run 'net user {name} *', or reset it in your directory or account settings. Enable multi-factor sign-in if available.",
    "remove_group_membership": "Approved. Remove {name} from the privileged group: 'net localgroup Administrators {name} /delete' (adjust the group name), or remove it in your directory.",
    "monitor": "Approved. CUSTOS keeps flagging new activity for {target}.",
}


class AlreadyDecided(RuntimeError):
    pass


def decide(db: Session, action_id: int, decision: str, analyst: str, note: str) -> ResponseAction:
    action = db.get(ResponseAction, action_id)
    if not action:
        raise LookupError("Action not found")
    claimed = db.execute(
        update(ResponseAction)
        .where(ResponseAction.id == action_id, ResponseAction.status == "pending")
        .values(status="approved" if decision == "approve" else "rejected", decided_by=analyst, decision_note=note, decided_at=utcnow())
    )
    if claimed.rowcount != 1:
        db.rollback()
        raise AlreadyDecided("A decision was already recorded for this action")
    db.refresh(action)
    label = f"ACT-{action.id:04d}"
    record(db, analyst, f"response.{action.status}", label, f"{action.title}. {note}".strip())
    if action.status == "approved":
        template = RUNBOOKS.get(action.action_type)
        if template:
            action.status = "executed"
            action.outcome = template.format(target=action.target, name=action.target.split("\\")[-1])
            record(db, analyst, "response.runbook", label, action.outcome)
        else:
            action.status = "failed"
            action.outcome = "No runbook exists for this action type"
    else:
        action.outcome = "Not executed"
    db.flush()
    _refresh(db, action.investigation_id)
    db.commit()
    bus.publish("response", action_id=action.id, investigation_id=action.investigation_id, status=action.status)
    return action


def _refresh(db: Session, investigation_id: int) -> None:
    investigation = db.get(Investigation, investigation_id)
    incident = db.get(Incident, investigation.incident_id) if investigation.incident_id else None
    actions = list(db.scalars(select(ResponseAction).where(ResponseAction.investigation_id == investigation_id).order_by(ResponseAction.id)))
    if all(a.status != "pending" for a in actions):
        investigation.status = "completed"
        if incident:
            executed = any(a.status == "executed" and a.action_type != "monitor" for a in actions)
            incident.status = "contained" if executed else "reviewed"
        record(db, "orchestrator", "investigation.closed", f"INV-{investigation_id:04d}", "All response decisions recorded")
    evidence = list(db.scalars(select(Evidence).where(Evidence.investigation_id == investigation_id).order_by(Evidence.id)))
    investigation.report_markdown = build_report(investigation, incident, investigation.result, evidence, actions)
