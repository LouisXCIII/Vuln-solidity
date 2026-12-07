pragma solidity ^0.4.24;

// Demo contract for pick_by_class/demo/run_one_contract.py (written for this demo, not taken from any dataset).
// Each function carries one textbook weakness so that the pipeline stages have something to show.
contract DemoBank {
    address public owner;
    mapping(address => uint256) public balances;
    address[] public investors;
    uint256 public price = 1 ether;
    uint256 public lastDraw;

    constructor() public {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner);
        _;
    }

    // IntegerOU (pre-0.8 arithmetic, no SafeMath) + DoSGas (array grows without bound)
    function deposit() public payable {
        balances[msg.sender] += msg.value;
        investors.push(msg.sender);
    }

    // Reentrancy: external call before the state write
    function withdraw() public {
        uint256 amount = balances[msg.sender];
        require(amount > 0);
        require(msg.sender.call.value(amount)());
        balances[msg.sender] = 0;
    }

    // UncheckedCall: return value of send is ignored
    function refund(address to, uint256 amount) public {
        require(balances[to] >= amount);
        balances[to] -= amount;
        to.send(amount);
    }

    // DoSGas + DoS: unbounded loop; the push payment (reverts on failure) sits in an internal callee
    function payDividends() public {
        for (uint256 i = 0; i < investors.length; i++) {
            _pay(investors[i], balances[investors[i]] / 100);
        }
    }

    function _pay(address to, uint256 amount) internal {
        to.transfer(amount);
    }

    // Timestamp: block time used as randomness
    function draw() public {
        require(now > lastDraw + 1 days);
        lastDraw = now;
        uint256 winner = uint256(keccak256(abi.encodePacked(block.timestamp))) % investors.length;
        investors[winner].transfer(address(this).balance / 10);
    }

    // TOD: owner can change the price while a buy is pending
    function setPrice(uint256 newPrice) public onlyOwner {
        price = newPrice;
    }

    function buy() public payable {
        require(msg.value >= price);
        balances[msg.sender] += msg.value / price;
    }

    // CallToUnknown: caller chooses the delegatecall target and data
    function forward(address target, bytes data) public {
        require(target.delegatecall(data));
    }

    // AccessControl: authorisation through tx.origin
    function kill() public {
        require(tx.origin == owner);
        selfdestruct(owner);
    }
}
