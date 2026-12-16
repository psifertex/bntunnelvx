"""TunnelVX bytecode VM support for Binary Ninja: architecture, calling convention, platform and view."""

from binaryninja import Architecture, Platform

from .tvx_arch import TunnelVX, TunnelVXCallingConvention, TunnelVXPlatform, ARCH_NAME
from .tvx_view import TunnelVXView


# The core keeps raw pointers to the Python callbacks of these objects: they must stay alive for
# the lifetime of the process, otherwise the first callback into a collected object segfaults.
_KEEPALIVE = []


def _register():
    try:
        Architecture[ARCH_NAME]
        return  # already registered (e.g. plugin loaded twice)
    except KeyError:
        pass
    TunnelVX.register()
    arch = Architecture[ARCH_NAME]
    cc = TunnelVXCallingConvention(arch, "tvx")
    arch.register_calling_convention(cc)
    arch.default_calling_convention = cc
    arch.standalone_platform.default_calling_convention = cc

    plat = TunnelVXPlatform(arch)
    plat.default_calling_convention = cc
    plat.register("tunnelvx")

    TunnelVXView.register()
    _KEEPALIVE.extend([arch, cc, plat])


_register()
