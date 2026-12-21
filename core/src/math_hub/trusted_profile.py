LEAN_VERSION = "4.36.0"
LEAN_COMMIT = "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9"
MATHLIB_COMMIT = "fc4f59e577feb1a4956671bc04ac18aaaf8cd842"
PROFILE_SHA256 = "32db3ee7fcd0eb2895e1c8f8bd2a5427d05bf73a0471c7f62cd4227d25382a1a"

def current_profile(version):
    return ("version "+LEAN_VERSION+",") in version and ("commit "+LEAN_COMMIT+",") in version and version.endswith("profile-sha256="+PROFILE_SHA256)
