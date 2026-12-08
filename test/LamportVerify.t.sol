// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {LamportVerify} from "../solidity/LamportVerify.sol";

/// LamportVerify takes the signature as calldata, as the contracts that use it do.
contract Verifier {
    function verify(bytes32 m, bytes32[2][256] calldata sig, bytes32 commitment) external pure returns (bool) {
        return LamportVerify.verify(m, sig, commitment);
    }
}

/// The Solidity verifier accepts every published vector, and nothing next to one.
contract LamportVerifyTest is Test {
    Verifier v;
    string json;

    function setUp() public {
        v = new Verifier();
        json = vm.readFile(string.concat(vm.projectRoot(), "/vectors/lamport.json"));
    }

    function _vector(uint256 k) internal view returns (bytes32 m, bytes32[2][256] memory sig, bytes32 c) {
        string memory at = string.concat("[", vm.toString(k), "]");
        m = vm.parseJsonBytes32(json, string.concat(at, ".message"));
        c = vm.parseJsonBytes32(json, string.concat(at, ".commitment"));
        bytes32[] memory flat = vm.parseJsonBytes32Array(json, string.concat(at, ".signature"));
        assertEq(flat.length, 512);
        for (uint256 i; i < 256; ++i) (sig[i][0], sig[i][1]) = (flat[2 * i], flat[2 * i + 1]);
    }

    function _count() internal view returns (uint256 n) {
        while (vm.keyExistsJson(json, string.concat("[", vm.toString(n), "]"))) ++n;
    }

    function test_everyVectorVerifies() public view {
        uint256 n = _count();
        assertGt(n, 0);
        for (uint256 k; k < n; ++k) {
            (bytes32 m, bytes32[2][256] memory sig, bytes32 c) = _vector(k);
            assertTrue(v.verify(m, sig, c), vm.toString(k));
        }
    }

    function testFuzz_anyFlippedMessageBitFails(uint8 vector, uint8 bit) public view {
        (bytes32 m, bytes32[2][256] memory sig, bytes32 c) = _vector(uint256(vector) % _count());
        assertFalse(v.verify(m ^ bytes32(uint256(1) << bit), sig, c));
    }

    function testFuzz_anyChangedSignatureWordFails(uint8 vector, uint8 i, bool half, bytes32 delta) public view {
        vm.assume(delta != 0);
        (bytes32 m, bytes32[2][256] memory sig, bytes32 c) = _vector(uint256(vector) % _count());
        sig[i][half ? 1 : 0] ^= delta;
        assertFalse(v.verify(m, sig, c));
    }

    function test_wrongCommitmentFails() public view {
        (bytes32 m, bytes32[2][256] memory sig, bytes32 c) = _vector(0);
        assertFalse(v.verify(m, sig, c ^ bytes32(uint256(1))));
    }
}
