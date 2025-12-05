
    pragma solidity ^0.8.30;

    contract SimpleVault {
        mapping(address => uint256) public balances;
        uint256 public totalReserves;

        function deposit() public payable {
            balances[msg.sender] += msg.value;
            totalReserves += msg.value;
        }
    }
    