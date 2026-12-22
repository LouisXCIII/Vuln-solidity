pragma solidity ^0.4.24;

// Ví dụ tự viết để minh hoạ pipeline (không phải hợp đồng thật)
contract Bank {
    mapping(address => uint256) public balances;
    address public owner;
    uint256 public totalDeposits;

    event Deposit(address indexed who, uint256 amount);

    constructor() public {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(tx.origin == owner);
        _;
    }

    function deposit() public payable {
        balances[msg.sender] += msg.value;      // cộng không kiểm tràn (0.4.x)
        totalDeposits += msg.value;
        emit Deposit(msg.sender, msg.value);
    }

    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount);
        msg.sender.call.value(amount)("");      // gọi ra ngoài trước
        balances[msg.sender] -= amount;          // cập nhật sau -> reentrancy
    }

    function sweep(address to) public onlyOwner {
        to.transfer(address(this).balance);
    }

    function helper(uint256 x) internal pure returns (uint256) {
        return x * 2;
    }
}
