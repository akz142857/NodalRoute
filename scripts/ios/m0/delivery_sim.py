"""Run two ad hoc identities on an explicitly named disposable, booted simulator."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LIB = ROOT / "target/ios-m0/iphonesimulator"


def build(directory, prefix):
    app = ROOT / "apps/ios/NodalRouteApp"
    for source in (HERE / "DeliverySimulation.swift", HERE / "PacketFlow.swift", HERE / "ProbeSupport.swift",
                   HERE / "MemorySample.swift", app / "ProfileBackup.swift", app / "ConnectionState.swift", app / "VPNController.swift",
                   app / "StabilityTrial.swift", app / "SessionDiagnostics.swift", app / "ProfileStore.swift", app / "RoutePolicy.swift", app / "Subscription.swift", app / "NodeCompiler.swift", app.parent / "Shared/TunnelHealth.swift", app.parent / "Shared/ConfigDelivery.swift"):
        shutil.copy(source, directory)
    (directory / "Bridge.h").write_text('#include "NRMobile.h"\n#include "NRCompiler.h"\n')
    group = "$(AppIdentifierPrefix)" + prefix + ".com.claycosmos.nodalroute.ios.delivery"
    private = "$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)"
    targets = {}
    for role in ("sender", "receiver"):
        targets[role] = {
            "type": "application", "platform": "iOS", "deploymentTarget": "17.0",
            "sources": [p.name for p in directory.glob("*.swift")],
            "info": {"path": role + ".plist", "properties": {
                "NRDeliveryGroup": group, "NRPrivateGroup": private, "UILaunchScreen": {},
                "SenderGroup": "$(AppIdentifierPrefix)" + prefix + ".sender"}},
            "entitlements": {"path": role + ".entitlements", "properties": {
                "keychain-access-groups": [private, group]}},
            "settings": {"PRODUCT_BUNDLE_IDENTIFIER": prefix + "." + role,
                         "SWIFT_OBJC_BRIDGING_HEADER": "Bridge.h", "SWIFT_VERSION": "6.0",
                         "HEADER_SEARCH_PATHS": [str(LIB), str(ROOT / "crates/ios-bridge/include")],
                         "LIBRARY_SEARCH_PATHS": [str(LIB)], "ENABLE_TESTABILITY": "NO",
                         "OTHER_LDFLAGS": "-lNRMobile -lnr_ios -framework Security -framework SystemConfiguration -lresolv"}
        }
    spec = {"name": "Delivery", "targets": targets,
            "schemes": {"Check": {"build": {"targets": {name: "all" for name in targets}}}}}
    (directory / "project.yml").write_text(json.dumps(spec))
    subprocess.run(["xcodegen", "generate"], cwd=directory, check=True)
    subprocess.run(["xcodebuild", "-quiet", "-scheme", "Check", "-sdk", "iphonesimulator", "-configuration", "Debug",
                    "-destination", "generic/platform=iOS Simulator", "-derivedDataPath", "build",
                    "ARCHS=arm64", "DEVELOPMENT_TEAM=", "CODE_SIGN_IDENTITY=-", "build"], cwd=directory, check=True)


def wait(path):
    for _ in range(80):
        if path.is_file():
            return path
        if (path.parent / "failed").exists():
            raise RuntimeError("Delivery check failed at " + path.name)
        time.sleep(0.1)
    raise TimeoutError(path.name)


def check(device, directory):
    def sim(command, *args):
        return subprocess.check_output(["xcrun", "simctl", command, device, *args], text=True).strip()

    prefix = "test.nodalroute.d" + uuid.uuid4().hex
    build(directory, prefix)
    installed = []
    dirs = {}
    try:
        for role in ("sender", "receiver"):
            bundle = prefix + "." + role
            sim("install", directory / "build/Build/Products/Debug-iphonesimulator" / (role + ".app"))
            installed.append(bundle)
            dirs[role] = Path(sim("get_app_container", bundle, "data")) / "tmp"
        sim("launch", installed[0])
        shutil.copyfile(wait(dirs["sender"] / "wire"), dirs["receiver"] / "wire")
        sim("launch", installed[1])
        receipt = wait(dirs["receiver"] / "receipt")
        shutil.copyfile(receipt, dirs["sender"] / "receipt.part")
        (dirs["sender"] / "receipt.part").rename(dirs["sender"] / "receipt")
        sim("launch", installed[0])
        wait(dirs["sender"] / "passed")
        print("Separate simulator identities: private index denied, shared key consumed once, WSS checked, receipt verified")
    finally:
        for bundle in installed:
            sim("uninstall", bundle)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("udid", type=uuid.UUID)
    with tempfile.TemporaryDirectory(dir=LIB.parent) as tmp:
        check(str(parser.parse_args().udid).upper(), Path(tmp))
