// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Experimental settlement adapter for AE-compatible OASIS signatures.
contract OasisAnvilEscrow {
    uint256 private constant Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256 private constant P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    uint256 private constant B = 7;
    uint8 private constant RECOVERY_OFFSET = 27;
    address private constant ZERO = 0x0000000000000000000000000000000000000000;

    struct Lock {
        address funder;
        address recipient;
        uint64 deadline;
        uint8 parity;
        bytes32 digest;
        uint256 keyX;
        uint256 value;
    }

    mapping(bytes32 => Lock) private locks;
    mapping(bytes32 => bool) private used;

    function fund(bytes32 id, address recipient, uint64 deadline, bytes32 digest, uint256 keyX, uint8 parity)
        external payable
    {
        if (used[id]) revert("invalid lock");
        require(msg.value != 0 && recipient != ZERO, "invalid lock");
        require(deadline > block.timestamp && keyX > 0 && keyX < Q && parity <= 1, "invalid parameters");
        used[id] = true;
        locks[id] = Lock(msg.sender, recipient, deadline, parity, digest, keyX, msg.value);
    }

    function claim(bytes32 id, uint256 e, uint256 s, uint256 nonceX, uint256 nonceY) external {
        Lock memory lock = locks[id];
        require(lock.value != 0 && block.timestamp < lock.deadline, "claim unavailable");
        require(verify(lock, e, s, nonceX, nonceY), "invalid OASIS signature");
        delete locks[id];
        pay(lock.recipient, lock.value);
    }

    function refund(bytes32 id) external {
        Lock memory lock = locks[id];
        require(lock.value != 0 && block.timestamp >= lock.deadline, "refund unavailable");
        delete locks[id];
        pay(lock.funder, lock.value);
    }

    function pay(address recipient, uint256 value) private {
        (bool sent,) = recipient.call{value: value}("");
        require(sent, "payment failed");
    }

    function verify(Lock memory lock, uint256 e, uint256 s, uint256 x, uint256 y)
        private pure returns (bool)
    {
        if (e == 0 || e >= Q || s == 0 || s >= Q || x >= P || y >= P) return false;
        if (mulmod(y, y, P) != addmod(mulmod(mulmod(x, x, P), x, P), B, P)) return false;
        if (uint256(sha256(abi.encodePacked(lock.digest, bytes32(x % Q)))) % Q != e) return false;

        // With key X as the ECDSA nonce point, recovery gives e*X + s*G.
        uint256 r = lock.keyX;
        address recovered = ecrecover(
            bytes32(Q - mulmod(s, r, Q)), RECOVERY_OFFSET + lock.parity,
            bytes32(r), bytes32(mulmod(e, r, Q))
        );
        address expected = address(uint160(uint256(keccak256(abi.encode(x, y)))));
        return recovered != ZERO && recovered == expected;
    }
}
