"""Tells the holder a KNR-2 credential was revoked, with the stock revocation_notification/2.0 message."""

from __future__ import annotations

import logging

from acapy_agent.admin.server import AdminResponder
from acapy_agent.core.profile import Profile
from acapy_agent.messaging.responder import BaseResponder
from acapy_agent.protocols.revocation_notification.v2_0.messages.revoke import Revoke
from acapy_agent.transport.outbound.status import OutboundSendStatus

from did_kanon.v2_0.revocation.records import KanonLeafRecord

LOGGER = logging.getLogger(__name__)

# The only format ACA-Py's schema allows, and one Credo accepts.
REVOCATION_FORMAT = "indy-anoncreds"


async def notify_holder(profile: Profile, record: KanonLeafRecord) -> None:
    """Best effort, a lost notice never fails the revoke. Skips a record whose leaf is not confirmed zero on chain."""
    if record.state != "revoked" or record.error or record.index is None or not record.leaf or not record.connection_id:
        return
    try:
        # A background task may hold the root wallet's responder, so bind the send to this tenant's profile.
        responder = AdminResponder(profile, profile.inject(BaseResponder).send_fn)
        status = await responder.send(
            Revoke(revocation_format=REVOCATION_FORMAT, credential_id=f"{record.cred_def_id}::{record.leaf}"),
            connection_id=record.connection_id,
        )
        if status == OutboundSendStatus.UNDELIVERABLE:
            LOGGER.warning("did:kanon: revocation notice for %s is undeliverable", record.cred_ex_id)
    except Exception as err:
        LOGGER.warning("did:kanon: revocation notice for %s failed: %s", record.cred_ex_id, err)
