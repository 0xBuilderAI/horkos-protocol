// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @dev Minimal ERC-8004-style validation registry mock for local E2E only.
///      Stores validation requests keyed by (agentId, validator); the real
///      ERC-8004 spec is still evolving, so Horkos isolates it behind
///      sdk/src/erc8004.ts — this mock just proves that module end-to-end.
contract MockValidationRegistry {
    struct Request {
        string requestURI;
        bytes32 requestHash;
        bool registered;
    }

    mapping(bytes32 => Request) private _requests;

    event ValidationRequested(uint256 indexed agentId, address indexed validator, bytes32 requestHash);

    function validationRequest(uint256 agentId, address validator, string calldata requestURI, bytes32 requestHash)
        external
    {
        _requests[_key(agentId, validator)] =
            Request({requestURI: requestURI, requestHash: requestHash, registered: true});
        emit ValidationRequested(agentId, validator, requestHash);
    }

    function getValidationStatus(uint256 agentId, address validator)
        external
        view
        returns (bool registered, uint256 score)
    {
        Request storage r = _requests[_key(agentId, validator)];
        return (r.registered, r.registered ? uint256(100) : 0);
    }

    function getRequestHash(uint256 agentId, address validator) external view returns (bytes32) {
        return _requests[_key(agentId, validator)].requestHash;
    }

    function _key(uint256 agentId, address validator) internal pure returns (bytes32) {
        return keccak256(abi.encode(agentId, validator));
    }
}
