"""Cases for ACC_V12_OPEN_INIT and for G48's one-shot-guard exclusion.

The rule: an initializer reachable by anyone, with no `initializer` modifier, no caller guard and no
hand-written run-once check, that writes state. Whoever calls it first owns what it sets.

G48 added the run-once check, because most initializers in the wild re-implement `initializer` by
hand - `require(slot0.sqrtPriceX96 == 0)`, `require(!_initialized)`, `require(reserve.aTokenAddress
== address(0))` - and that IS the protection. Two bugs in that exclusion were found by these cases
and not by any corpus: `params_of` returns (type, name) pairs, so a comparison against a PARAMETER
read as a run-once check; and the revert message is a string literal, so `require(x == 0, "x")`
contributed the identifier `x` from inside the message.

Run: python3 -I pick_by_class/rules_v11/acc_v12_openinit_cases.py
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import acc_v12 as A

def F(body):
    return 'ACC_V12_OPEN_INIT' in A.fires(body)

# ------------------------------------------------------------------ must fire
TOKENDROP = '''function initialize(address _measure, address _asset) external {
        measure = IERC20Upgradeable(_measure);
        asset = IERC20Upgradeable(_asset);
        factory = msg.sender;
    }'''
# the real February 2024 theft, found only after fetch_sources.py learned to follow a proxy (G45)
LINEARVESTING = '''function init(
        IERC20 initToken,
        uint256 initPeriods,
        uint256 initInterval
    ) public {
        token = initToken;
        periods = initPeriods;
        interval = initInterval;
        owner = _msgSender();
    }'''
PARAM_ZERO = '''function initialize(uint256 _x) external {
        require(_x == 0, "x");
        stored = _x;
    }'''
MSG_STRING = '''function initialize(address o) external {
        require(o != address(0), "zero");
        owner = o;
    }'''
SETUP = '''function setup(address[] memory _owners, uint256 _threshold) public {
        threshold = _threshold;
        owners = _owners;
    }'''

# the INVERSE of a run-once check demands the value already be set, which is a different condition
REQ_NONZERO = '''function initialize(address o) external {
        require(registry != address(0), "registry unset");
        owner = o;
    }'''
IF_ZERO_REVERT = '''function initialize(address o) external {
        if (registry == address(0)) revert NotReady();
        owner = o;
    }'''

# ------------------------------------------------------------------ must NOT fire
MOD_INITIALIZER = '''function initialize(address o) external initializer {
        owner = o;
    }'''
ONESHOT_STATE = '''function initialize(uint160 sqrtPriceX96) external override {
        require(slot0.sqrtPriceX96 == 0, "AI");
        slot0 = Slot0({ sqrtPriceX96: sqrtPriceX96, unlocked: true });
    }'''
ONESHOT_ADDR = '''function init(DataTypes.ReserveData storage reserve, address aTokenAddress) external {
        require(reserve.aTokenAddress == address(0), Errors.RL_RESERVE_ALREADY_INITIALIZED);
        reserve.aTokenAddress = aTokenAddress;
    }'''
ONESHOT_BOOL = '''function initialize(address owner) external {
        require(owner != address(0), "x");
        require(!sls._initialized, "y");
        DiamondStorageLib.setContractOwner(owner);
        sls._initialized = true;
    }'''
ONESHOT_IF = '''function initialize(address o) external {
        if (owner != address(0)) revert AlreadyInit();
        owner = o;
    }'''
MOD_NOTINIT = '''function initialize(uint256 _startBlock) public notInitialized {
        startBlock = _startBlock;
        initialized = true;
        operator = msg.sender;
    }'''
MOD_AUTH = '''function init(address to) external auth returns (uint256 minted) {
        minted = _init(to);
    }'''
MOD_ONLYOWNER = '''function initialize(address o) external onlyOwner {
        owner = o;
    }'''
INLINE_SENDER = '''function initialize(address o) external {
        require(msg.sender == admin, "no");
        owner = o;
    }'''
INTERNAL = '''function initialize(address o) internal {
        owner = o;
    }'''
NO_WRITE = '''function initialize() external view returns (address) {
        return owner;
    }'''
NOT_AN_INIT = '''function setOwner(address o) external {
        owner = o;
    }'''

CASES = [
    ('TokenDrop.initialize (DAppSCAN dev TP)', TOKENDROP,       True),
    ('LinearVesting.init (2024-02 theft)',     LINEARVESTING,   True),
    ('require on a PARAMETER is not run-once', PARAM_ZERO,      True),
    ('an identifier inside a revert message',  MSG_STRING,      True),
    ('setup() counts as an initializer',       SETUP,           True),
    ('require(x != 0) is NOT run-once',        REQ_NONZERO,     True),
    ('if (x == 0) revert is NOT run-once',     IF_ZERO_REVERT,  True),
    ('the initializer modifier',               MOD_INITIALIZER, False),
    ('run-once: state == 0',                   ONESHOT_STATE,   False),
    ('run-once: state == address(0)',          ONESHOT_ADDR,    False),
    ('run-once: !bool flag',                   ONESHOT_BOOL,    False),
    ('run-once: if (...) revert',              ONESHOT_IF,      False),
    ('modifier notInitialized',                MOD_NOTINIT,     False),
    ('modifier auth, bare',                    MOD_AUTH,        False),
    ('modifier onlyOwner',                     MOD_ONLYOWNER,   False),
    ('inline msg.sender check',                INLINE_SENDER,   False),
    ('internal visibility',                    INTERNAL,        False),
    ('writes nothing',                         NO_WRITE,        False),
    ('not an initializer at all',              NOT_AN_INIT,     False),
]

PIECES = [
    ('params_of gives (type, name) pairs',
     lambda: A.params_of(A.split_decl(PARAM_ZERO)[0]), [('uint256', '_x')]),
    ('a parameter is not a run-once check',
     lambda: A._oneshot_guard(*A.split_decl(PARAM_ZERO)), False),
    ('a state variable is',
     lambda: A._oneshot_guard(*A.split_decl(ONESHOT_STATE)), True),
    ('a revert message is not a name',
     lambda: A._oneshot_guard(*A.split_decl(MSG_STRING)), False),
]

if __name__ == '__main__':
    bad = 0
    for label, body, want in CASES:
        got = F(body)
        ok = got == want
        bad += not ok
        print('%-5s %-42s -> %-5s%s' % ('ok' if ok else 'FAIL', label, got,
                                        '' if ok else '  want %s' % want))
    print()
    for label, fn, want in PIECES:
        try:
            got = fn()
        except Exception as e:
            got = 'EXC %s' % e
        ok = got == want
        bad += not ok
        print('%-5s %-42s -> %-5s%s' % ('ok' if ok else 'FAIL', label, got,
                                        '' if ok else '  want %s' % (want,)))
    n = len(CASES) + len(PIECES)
    print('\n%d/%d pass' % (n - bad, n))
    sys.exit(1 if bad else 0)
