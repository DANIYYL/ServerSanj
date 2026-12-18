PROFILES = ("developer", "online-shop", "filtering-only", "all")
DEVELOPMENT = {"packages", "os", "containers", "code-tools"}
SHOP = DEVELOPMENT | {"payment", "sms-otp", "iran-services", "email", "ai"}
DIAGNOSTIC = {"social", "iran-filtering"}


def scoring_flags(name: str, has_critical: bool) -> dict[str, bool]:
    return {
        "developer": name in DEVELOPMENT,
        "online-shop": name in SHOP,
        "filtering-only": False,
        "all": name not in DIAGNOSTIC and has_critical,
    }


def select(registry, profile: str, sets: list[str], tests: list[str]) -> list[str]:
    requested = {"avail." + name for name in sets} | set(tests)
    unknown = requested - registry.keys()
    if unknown:
        raise ValueError("Unknown tests: " + ", ".join(sorted(unknown)))
    return [
        test.id for test in registry.values()
        if test.locked_on or test.id.startswith("info.") or (
            test.id in requested if requested else (
                profile != "filtering-only"
                or test.id.startswith("avail.")
                or test.id == "dns.quality"
            )
        )
    ]


def critical_tests(profile: str) -> set[str]:
    tests = {"net.ports", "dns.quality", "hw.disk", "hw.cpu", "net.throttle"}
    if profile == "online-shop":
        tests.add("iran.reach")
    return tests
