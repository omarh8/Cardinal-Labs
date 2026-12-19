"""Cardinal RLVR reward environment and training harness (defense-only, read-only).

Open-source interface, environment and harness code. It contains no model
weights, no training results and no customer or plant data.
"""
from .env import RewardConfig, RewardEnv, build_prompt, make_trl_reward_func, oracle, score
from .schema import Claim, ClaimFormatError, parse_claim

__all__ = [
    "Claim", "ClaimFormatError", "RewardConfig", "RewardEnv", "build_prompt",
    "make_trl_reward_func", "oracle", "parse_claim", "score",
]
