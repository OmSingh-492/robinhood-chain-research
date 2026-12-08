// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

contract Probe {
    function unlockCallback(bytes calldata data) external returns (bytes memory) {
        return run(data);
    }

    function lockAcquired(bytes calldata data) external returns (bytes memory) {
        return run(data);
    }

    fallback(bytes calldata data) external returns (bytes memory) {
        return run(data);
    }

    function run(bytes calldata data) internal returns (bytes memory) {
        (, bytes memory r) = address(uint160(uint256(bytes32(data[:32])))).call(data[32:]);
        assembly {
            revert(add(r, 32), mload(r))
        }
    }
}

contract ProbeEkubo {
    fallback(bytes calldata data) external returns (bytes memory) {
        (, bytes memory r) = address(uint160(uint256(bytes32(data[36:68])))).call(data[68:]);
        assembly {
            revert(add(r, 32), mload(r))
        }
    }
}

contract BigBalance {
    fallback(bytes calldata) external returns (bytes memory) {
        return abi.encode(uint256(1) << 200);
    }
}

contract Quoter {
    receive() external payable {}

    fallback() external payable {
        assembly {
            let n := sub(calldatasize(), 4)
            calldatacopy(0, 4, n)
            revert(0, n)
        }
    }
}
