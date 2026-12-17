// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/token/ERC721/ERC721.sol";

// agent identity registry, ERC-8004 identity-registry shape.
// tokenId -> agentURI (off-chain card: endpoint, pubkey, capabilities).
// no fee, no KYC, no per-address cap on mint. that's the point: cost
// of a fresh identity here is gas only. see ReputationRegistry{Naive,Gated}
// for what that buys an attacker.
contract IdentityRegistry is ERC721 {
    uint256 private _nextId;

    mapping(uint256 => string) public agentURI;
    mapping(address => uint256[]) public agentsOf;

    event AgentRegistered(uint256 indexed agentId, address indexed owner, string agentURI);

    constructor() ERC721("MockAgentIdentity", "MAID") {}

    function register(string calldata uri) external returns (uint256 agentId) {
        agentId = ++_nextId;
        _safeMint(msg.sender, agentId);
        agentURI[agentId] = uri;
        agentsOf[msg.sender].push(agentId);
        emit AgentRegistered(agentId, msg.sender, uri);
    }

    function totalAgents() external view returns (uint256) {
        return _nextId;
    }

    function agentsOfOwner(address owner) external view returns (uint256[] memory) {
        return agentsOf[owner];
    }
}
