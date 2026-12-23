"""按攻击类型注册的真值验证器包。"""
from __future__ import annotations

from groundtruth.truth_verifiers.csrf import (
    CsrfStateChangeProvider,
    StateChangeProvider,
)
from groundtruth.truth_verifiers.phase3 import (
    FileUploadMarkerProvider,
    FileUploadProvider,
    NosqlLogProvider,
    NosqlProvider,
    PathTraversalFileMarkerProvider,
    PathTraversalProvider,
    SstiProvider,
    TemplateMarkerProvider,
    template_arithmetic_results,
)
from groundtruth.truth_verifiers.redirect import (
    OpenRedirectLocationProvider,
    OpenRedirectProvider,
)
from groundtruth.truth_verifiers.side_channel import (
    CommandInjectionProvider,
    CommandLogProvider,
    FileOrOastProvider,
    OastCallbackProvider,
    SsrfProvider,
    XxeProvider,
)
from groundtruth.truth_verifiers.xss import XssReflectionProvider

__all__ = [
    "XssReflectionProvider",
    "CommandInjectionProvider",
    "CommandLogProvider",
    "SsrfProvider",
    "OastCallbackProvider",
    "XxeProvider",
    "FileOrOastProvider",
    "PathTraversalProvider",
    "PathTraversalFileMarkerProvider",
    "FileUploadProvider",
    "FileUploadMarkerProvider",
    "SstiProvider",
    "TemplateMarkerProvider",
    "NosqlProvider",
    "NosqlLogProvider",
    "template_arithmetic_results",
    "OpenRedirectProvider",
    "OpenRedirectLocationProvider",
    "CsrfStateChangeProvider",
    "StateChangeProvider",
]
