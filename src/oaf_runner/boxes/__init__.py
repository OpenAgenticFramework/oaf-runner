# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M10's boxes: ``start_box``, ``stop_box``, ``get_box``, and the death of a box.

``runner_check`` and ``capacity`` are ``oaf_runner.health``; the sweeper and the reconciliation
after a restart are ``oaf_runner.sweeper``. ``attach_box``, the ``boxes`` table and the tenancy
consumer are the rest of P2-2 and are not here.
"""

from oaf_runner.boxes.events import BoxEventWatcher
from oaf_runner.boxes.service import (
    BoxObserver,
    BoxService,
    BrokerControl,
    BrokerTokens,
    NullBrokerControl,
)
from oaf_runner.boxes.store import BoxRecord, BoxStore
from oaf_runner.boxes.wiring import LocalBoxes, local_boxes

__all__ = [
    "BoxEventWatcher",
    "BoxObserver",
    "BoxRecord",
    "BoxService",
    "BoxStore",
    "BrokerControl",
    "BrokerTokens",
    "LocalBoxes",
    "NullBrokerControl",
    "local_boxes",
]
