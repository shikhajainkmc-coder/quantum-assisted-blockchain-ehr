// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

/**
 * On-chain authorization/audit only.
 * No QKD secret, AES key, private key, or decryptable token is handled here.
 * Compatible with OpenZeppelin Contracts 4.9.6.
 */
contract HIAuthorization is Ownable {
    using ECDSA for bytes32;

    enum Role { None, Patient, Doctor, Pharmacist }

    struct Authorization {
        bytes32 institutionId;
        address patient;
        address subject;
        Role role;
        bytes32 cidHash;
        bytes32 requestId;
        uint256 expiry;
    }

    constructor() Ownable(msg.sender) {}
    mapping(bytes32 => address) public institutionSigner;
    mapping(address => mapping(address => mapping(Role => bool))) public consent;
    mapping(bytes32 => bool) public consumedRequest;

    bytes32 private constant AUTH_TYPEHASH = keccak256(
        "Authorization(bytes32 institutionId,address patient,address subject,uint8 role,bytes32 cidHash,bytes32 requestId,uint256 expiry)"
    );

    event InstitutionSignerUpdated(bytes32 indexed institutionId, address indexed signer);
    event ConsentUpdated(address indexed patient, address indexed subject, Role role, bool granted);
    event AccessAuthorized(bytes32 indexed institutionId, address indexed patient,
        address indexed subject, Role role, bytes32 cidHash, bytes32 requestId);

    function setInstitutionSigner(bytes32 institutionId, address signer) external onlyOwner {
        require(institutionId != bytes32(0) && signer != address(0), "Invalid input");
        institutionSigner[institutionId] = signer;
        emit InstitutionSignerUpdated(institutionId, signer);
    }

    function setConsent(address subject, Role role, bool granted) external {
        require(subject != address(0), "Invalid subject");
        require(role == Role.Doctor || role == Role.Pharmacist || role == Role.Patient,
            "Unsupported role");
        consent[msg.sender][subject][role] = granted;
        emit ConsentUpdated(msg.sender, subject, role, granted);
    }

    function authorize(Authorization calldata a, bytes calldata signature) external {
        address signer = institutionSigner[a.institutionId];
        require(signer != address(0), "Unknown institution");
        require(a.patient != address(0) && a.subject != address(0), "Invalid identity");
        require(a.cidHash != bytes32(0) && a.requestId != bytes32(0), "Invalid identifier");
        require(block.timestamp <= a.expiry, "Authorization expired");
        require(!consumedRequest[a.requestId], "Request already used");

        if (a.role == Role.Patient) {
            require(a.subject == a.patient, "Patient role mismatch");
        } else {
            require(a.role == Role.Doctor || a.role == Role.Pharmacist, "Invalid role");
            require(consent[a.patient][a.subject][a.role], "Patient consent absent");
        }

        bytes32 structHash = keccak256(abi.encode(
            AUTH_TYPEHASH, a.institutionId, a.patient, a.subject, uint8(a.role),
            a.cidHash, a.requestId, a.expiry
        ));
        bytes32 digest = keccak256(abi.encodePacked(
            "\x19\x01", _domainSeparator(), structHash
        ));
        require(ECDSA.recover(digest, signature) == signer, "Invalid HI signature");

        consumedRequest[a.requestId] = true;
        emit AccessAuthorized(a.institutionId, a.patient, a.subject,
            a.role, a.cidHash, a.requestId);
    }

    function _domainSeparator() internal view returns (bytes32) {
        return keccak256(abi.encode(
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256(bytes("HIAuthorization")),
            keccak256(bytes("1")),
            block.chainid,
            address(this)
        ));
    }
}
