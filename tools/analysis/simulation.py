"""Run the shared Wi-Fi contract and build the hostap interop fixture."""
from tools.analysis import hostap, reference
from tools.apple import probe
from tools.core.common import run


def software(work, extra):
    mocks = reference.stubs(work)
    print("Software backend")
    run(reference.compile_test(work, mocks, extra), timeout=30)
    run(reference.compile_test(work, mocks, extra, thread=True), timeout=30)
    return mocks


def authenticated(work, mocks, extra):
    secure = probe.host_object(work, "wifi/bridge/security.rs")
    crypto_folder, _ = hostap.prepare(work)
    primitives = hostap.compile_object(work, crypto_folder)
    ap = hostap.access_point(work)
    auth = [secure, primitives, *ap]
    software = reference.compile_test(work, mocks, extra, auth)
    return auth, software
