# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The credential broker on ``:8080`` and its API relay on ``:8081`` (contract M10 section 3).

``core`` is the broker's request path, ``relay`` the API relay's, ``upstream`` the one way either
opens a connection, and ``server`` the HTTP/1.1 listener that hands each request to them with its
request-target exactly as it was on the wire.
"""
