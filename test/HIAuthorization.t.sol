
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../src/HIAuthorization.sol";

contract HIAuthorizationTest is Test {
    HIAuthorization auth;

    uint256 internal hiPrivateKey = 0xA11CE;
    address internal hiSigner;

    address internal patient = address(0x1002);
    address internal doctor = address(0x1003);

    bytes32 internal institutionId = bytes32("HI_001");

    bytes32 internal constant AUTH_TYPEHASH = keccak256(
        "Authorization(bytes32 institutionId,address patient,address subject,uint8 role,bytes32 cidHash,bytes32 requestId,uint256 expiry)"
    );

    function setUp() public {
        auth = new HIAuthorization();

        hiSigner = vm.addr(hiPrivateKey);

        auth.setInstitutionSigner(institutionId, hiSigner);

        vm.prank(patient);
        auth.setConsent(doctor, HIAuthorization.Role.Doctor, true);
    }

    function makeAuthorization(
        bytes32 requestId,
        uint256 expiry
    ) internal view returns (
        HIAuthorization.Authorization memory a
    ) {
        a.institutionId = institutionId;
        a.patient = patient;
        a.subject = doctor;
        a.role = HIAuthorization.Role.Doctor;
        a.cidHash = keccak256("EHR_RECORD_001");
        a.requestId = requestId;
        a.expiry = expiry;
    }

    function signAuthorization(
        HIAuthorization.Authorization memory a,
        uint256 signingKey
    ) internal view returns (bytes memory signature) {

        bytes32 structHash = keccak256(
            abi.encode(
                AUTH_TYPEHASH,
                a.institutionId,
                a.patient,
                a.subject,
                uint8(a.role),
                a.cidHash,
                a.requestId,
                a.expiry
            )
        );

        bytes32 domainSeparator = keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
                ),
                keccak256(bytes("HIAuthorization")),
                keccak256(bytes("1")),
                block.chainid,
                address(auth)
            )
        );

        bytes32 digest = keccak256(
            abi.encodePacked("\x19\x01", domainSeparator, structHash)
        );

        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(signingKey, digest);

        return abi.encodePacked(r, s, v);
    }

    function testValidEIP712Authorization() public {
        bytes32 requestId = keccak256("VALID_REQUEST_001");

        HIAuthorization.Authorization memory a =
            makeAuthorization(requestId, block.timestamp + 3600);

        bytes memory signature = signAuthorization(a, hiPrivateKey);

        auth.authorize(a, signature);

        assertTrue(auth.consumedRequest(requestId));
    }

    function testInvalidHISignatureRejected() public {
        bytes32 requestId = keccak256("INVALID_SIGNATURE_001");

        HIAuthorization.Authorization memory a =
            makeAuthorization(requestId, block.timestamp + 3600);

        uint256 wrongKey = 0xB0B;

        bytes memory signature = signAuthorization(a, wrongKey);

        vm.expectRevert("Invalid HI signature");
        auth.authorize(a, signature);
    }

    function testExpiredAuthorizationRejected() public {
        bytes32 requestId = keccak256("EXPIRED_REQUEST_001");

        HIAuthorization.Authorization memory a =
            makeAuthorization(requestId, block.timestamp - 1);

        bytes memory signature = signAuthorization(a, hiPrivateKey);

        vm.expectRevert("Authorization expired");
        auth.authorize(a, signature);
    }

    function testDuplicateRequestRejected() public {
        bytes32 requestId = keccak256("DUPLICATE_REQUEST_001");

        HIAuthorization.Authorization memory a =
            makeAuthorization(requestId, block.timestamp + 3600);

        bytes memory signature = signAuthorization(a, hiPrivateKey);

        auth.authorize(a, signature);

        vm.expectRevert("Request already used");
        auth.authorize(a, signature);
    }

    function testConsentRevokedAuthorizationRejected() public {
        vm.prank(patient);
        auth.setConsent(doctor, HIAuthorization.Role.Doctor, false);

        bytes32 requestId = keccak256("REVOKED_CONSENT_001");

        HIAuthorization.Authorization memory a =
            makeAuthorization(requestId, block.timestamp + 3600);

        bytes memory signature = signAuthorization(a, hiPrivateKey);

        vm.expectRevert("Patient consent absent");
        auth.authorize(a, signature);
    }

    function testUnknownInstitutionRejected() public {
        HIAuthorization.Authorization memory a =
            makeAuthorization(
                keccak256("UNKNOWN_HI_001"),
                block.timestamp + 3600
            );

        a.institutionId = bytes32("UNKNOWN_HI");

        vm.expectRevert("Unknown institution");
        auth.authorize(a, "");
    }
}
