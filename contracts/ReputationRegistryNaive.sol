// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./IdentityRegistry.sol";

// open feedback, no proof of work done, no cost beyond gas. this is the
// control group — what you get if the validation-registry gate referenced
// in the ERC-8004 spec is skipped or not yet wired up. don't deploy this.
contract ReputationRegistryNaive {
    IdentityRegistry public immutable identity;

    struct Agg {
        uint256 count;
        uint256 scoreSum;
    }

    mapping(uint256 => Agg) public reputation;
    mapping(uint256 => mapping(address => uint256)) public feedbackCountFrom;

    event FeedbackSubmitted(uint256 indexed agentId, address indexed rater, uint8 score, string comment);

    constructor(address identityRegistry) {
        identity = IdentityRegistry(identityRegistry);
    }

    function submitFeedback(uint256 agentId, uint8 score, string calldata comment) external {
        require(score <= 100, "score 0-100");
        require(bytes(identity.agentURI(agentId)).length != 0, "unknown agent");
        Agg storage a = reputation[agentId];
        a.count += 1;
        a.scoreSum += score;
        feedbackCountFrom[agentId][msg.sender] += 1;
        emit FeedbackSubmitted(agentId, msg.sender, score, comment);
    }

    function averageScore(uint256 agentId) external view returns (uint256) {
        Agg storage a = reputation[agentId];
        return a.count == 0 ? 0 : a.scoreSum / a.count;
    }
}
