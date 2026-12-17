// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./IdentityRegistry.sol";

// three cheap frictions, each closing one hole in the naive contract:
//   1. rater must hold an identity token (floor cost = one mint)
//   2. bonded feedback (N fake votes cost N * BOND, non-refundable here)
//   3. weight ramps linearly over AGE_WINDOW blocks from first-seen —
//      a rater minted this block carries ~0 weight regardless of what
//      it submits. a flood has to season before it counts.
contract ReputationRegistryGated {
    IdentityRegistry public immutable identity;
    uint256 public constant BOND = 0.01 ether;
    uint256 public constant AGE_WINDOW = 50;

    struct Agg {
        uint256 weightedSum; // sum(score * weight), weight scaled 1e18
        uint256 weightSum;
    }

    mapping(uint256 => Agg) private reputation;
    mapping(address => uint256) public raterRegisteredAtBlock;
    mapping(uint256 => mapping(address => bool)) public hasRated;

    event FeedbackSubmitted(uint256 indexed agentId, address indexed rater, uint8 score, uint256 weight);

    constructor(address identityRegistry) {
        identity = IdentityRegistry(identityRegistry);
    }

    function _raterAge(address rater) internal returns (uint256) {
        uint256 first = raterRegisteredAtBlock[rater];
        if (first == 0) {
            require(identity.agentsOfOwner(rater).length > 0, "rater must hold an agent identity");
            raterRegisteredAtBlock[rater] = block.number;
            return 0;
        }
        return block.number - first;
    }

    function submitFeedback(uint256 agentId, uint8 score) external payable {
        require(score <= 100, "score 0-100");
        require(bytes(identity.agentURI(agentId)).length != 0, "unknown agent");
        require(msg.value >= BOND, "bond required");
        require(!hasRated[agentId][msg.sender], "already rated this agent once");
        hasRated[agentId][msg.sender] = true;

        uint256 age = _raterAge(msg.sender);
        uint256 weight = age >= AGE_WINDOW ? 1e18 : (age * 1e18) / AGE_WINDOW;

        Agg storage a = reputation[agentId];
        a.weightedSum += score * weight;
        a.weightSum += weight;

        emit FeedbackSubmitted(agentId, msg.sender, score, weight);
    }

    function averageScore(uint256 agentId) external view returns (uint256) {
        Agg storage a = reputation[agentId];
        return a.weightSum == 0 ? 0 : a.weightedSum / a.weightSum;
    }
}
