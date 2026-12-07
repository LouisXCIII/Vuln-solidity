import os
import json
from pathlib import Path
from typing import Optional, Dict, Any
from dataclasses import dataclass, asdict, field
@dataclass
class AppConfig:
    """Application configuration with sensible defaults."""
    # File paths
    vocab_file: Path = field(default_factory=lambda: Path("vocab.json"))
    contracts_dir: Path = field(default_factory=lambda: Path("data/contracts"))
    output_dir: Path = field(default_factory=lambda: Path("ml_output"))
    # Processing settings
    timeout_per_file: int = 1800  # 30 minutes - based on avg file size
    timeout_analysis: int = 1800  # 30 minutes - complex AST parsing
    timeout_slicing: int = 300    # 5 minutes - lightweight operation
    timeout_extraction: int = 180  # 3 minutes - feature extraction
    # Batch processing
    batch_size: int = 10
    max_workers: int = 14
    # Resource limits
    max_file_size_mb: int = 10  # Maximum file size in MB
    max_memory_gb: int = 30      # Maximum memory usage in GB
    # Slicing method
    slicing_method: str = "extractor"  # Options: extractor, optimal
    # Feature flags
    enable_graph_features: bool = True
    enable_semantic_features: bool = True
    enable_gpu: bool = True
    def __post_init__(self):
        """Convert string paths to Path objects."""
        self.vocab_file = Path(self.vocab_file)
        self.contracts_dir = Path(self.contracts_dir)
        self.output_dir = Path(self.output_dir)
    @property
    def max_file_size_bytes(self) -> int:
        """Convert max file size to bytes."""
        return self.max_file_size_mb * 1024 * 1024
    def validate(self) -> None:
        if self.timeout_per_file <= 0:
            raise ValueError("timeout_per_file must be positive")
        if self.batch_size <= 0:
            raise ValueError("batch_size must be positive")
        if self.max_workers <= 0:
            raise ValueError("max_workers must be positive")
        if self.slicing_method not in ["extractor", "optimal"]:
            raise ValueError(f"Invalid slicing_method: {self.slicing_method}")
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary with string paths."""
        data = asdict(self)
        data['vocab_file'] = str(self.vocab_file)
        data['contracts_dir'] = str(self.contracts_dir)
        data['output_dir'] = str(self.output_dir)
        return data
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'AppConfig':
        """Create config from dictionary."""
        return cls(**data)
class ConfigLoader:
    ENV_PREFIX = "SOLIDITY_VULN_"
    @classmethod
    def load(cls, config_file: Optional[Path] = None) -> AppConfig:
        # Start with defaults
        config = AppConfig()
        # Override with config file if exists
        if config_file and config_file.exists():
            config = cls._load_from_file(config_file)
        elif Path("config.json").exists():
            config = cls._load_from_file(Path("config.json"))
        # Override with environment variables
        config = cls._load_from_env(config)
        # Validate final configuration
        config.validate()
        return config
    @classmethod
    def _load_from_file(cls, config_file: Path) -> AppConfig:
        """Load configuration from JSON file."""
        try:
            with open(config_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
            return AppConfig.from_dict(data)
        except Exception as e:
            print(f" Warning: Failed to load config from {config_file}: {e}")
            print(f"   Using default configuration")
            return AppConfig()
    @classmethod
    def _load_from_env(cls, config: AppConfig) -> AppConfig:
        env_mapping = {
            'VOCAB_FILE': 'vocab_file',
            'CONTRACTS_DIR': 'contracts_dir',
            'OUTPUT_DIR': 'output_dir',
            'TIMEOUT_PER_FILE': 'timeout_per_file',
            'TIMEOUT_ANALYSIS': 'timeout_analysis',
            'TIMEOUT_SLICING': 'timeout_slicing',
            'TIMEOUT_EXTRACTION': 'timeout_extraction',
            'BATCH_SIZE': 'batch_size',
            'MAX_WORKERS': 'max_workers',
            'MAX_FILE_SIZE_MB': 'max_file_size_mb',
            'SLICING_METHOD': 'slicing_method',
        }
        for env_key, attr_name in env_mapping.items():
            full_env_key = f"{cls.ENV_PREFIX}{env_key}"
            env_value = os.getenv(full_env_key)
            if env_value is not None:
                # Convert to appropriate type
                attr_type = type(getattr(config, attr_name))
                if attr_type == Path:
                    setattr(config, attr_name, Path(env_value))
                elif attr_type == int:
                    setattr(config, attr_name, int(env_value))
                elif attr_type == bool:
                    setattr(config, attr_name, env_value.lower() in ('true', '1', 'yes'))
                else:
                    setattr(config, attr_name, env_value)
        return config
    @classmethod
    def save(cls, config: AppConfig, config_file: Path) -> None:
        """Save configuration to JSON file."""
        config_file.parent.mkdir(parents=True, exist_ok=True)
        with open(config_file, 'w', encoding='utf-8') as f:
            json.dump(config.to_dict(), f, indent=2)
        print(f" Configuration saved to {config_file}")
class PathDetector:
    COMMON_VOCAB_NAMES = ['vocab.json', 'vocabulary.json', 'tokenizer_vocab.json']
    COMMON_CONTRACT_DIRS = ['contracts', 'SourceCodes', 'data/contracts', 'Timestamp']
    @staticmethod
    def find_vocab_file() -> Optional[Path]:
        # Try environment variable first
        env_path = os.getenv('VOCAB_FILE_PATH')
        if env_path and Path(env_path).exists():
            return Path(env_path)
        # Search in common locations
        search_dirs = [
            Path.cwd(),
            Path.cwd().parent,
            Path(__file__).parent,
            Path(__file__).parent.parent,
        ]
        for search_dir in search_dirs:
            for vocab_name in PathDetector.COMMON_VOCAB_NAMES:
                vocab_path = search_dir / vocab_name
                if vocab_path.exists():
                    return vocab_path
        return None
    @staticmethod
    def find_contracts_dir() -> Optional[Path]:
        # Try environment variable first
        env_path = os.getenv('CONTRACTS_DIR_PATH')
        if env_path and Path(env_path).exists():
            return Path(env_path)
        # Search in common locations
        search_dirs = [
            Path.cwd(),
            Path.cwd().parent,
            Path(__file__).parent,
            Path(__file__).parent.parent,
        ]
        for search_dir in search_dirs:
            for contract_dir_name in PathDetector.COMMON_CONTRACT_DIRS:
                contract_path = search_dir / contract_dir_name
                if contract_path.exists() and contract_path.is_dir():
                    return contract_path
        return None
# Public API
_config_instance: Optional[AppConfig] = None
def get_config(config_file: Optional[Path] = None, force_reload: bool = False) -> AppConfig:
    global _config_instance
    if _config_instance is None or force_reload:
        _config_instance = ConfigLoader.load(config_file)
    return _config_instance
def setup_config_interactive() -> AppConfig:
    print("=" * 70)
    print("Solidity Vulnerability Detection - Configuration Setup")
    print("=" * 70)
    print()
    # Auto-detect paths
    print(" Auto-detecting paths...")
    auto_vocab = PathDetector.find_vocab_file()
    auto_contracts = PathDetector.find_contracts_dir()
    if auto_vocab:
        print(f"   Found vocab file: {auto_vocab}")
    else:
        print(f"   Warning: Vocab file not found")
    if auto_contracts:
        print(f"   Found contracts directory: {auto_contracts}")
    else:
        print(f"   Warning: Contracts directory not found")
    print()
    # Create config
    config = AppConfig()
    if auto_vocab:
        config.vocab_file = auto_vocab
    else:
        vocab_input = input(f"Enter vocab file path [{config.vocab_file}]: ").strip()
        if vocab_input:
            config.vocab_file = Path(vocab_input)
    if auto_contracts:
        config.contracts_dir = auto_contracts
    else:
        contracts_input = input(f"Enter contracts directory path [{config.contracts_dir}]: ").strip()
        if contracts_input:
            config.contracts_dir = Path(contracts_input)
    # Validate paths exist
    if not config.vocab_file.exists():
        print(f" Warning: Vocab file not found: {config.vocab_file}")
    if not config.contracts_dir.exists():
        print(f" Warning: Contracts directory not found: {config.contracts_dir}")
    # Save configuration
    save_config = input("\nSave configuration to config.json? [Y/n]: ").strip().lower()
    if save_config != 'n':
        ConfigLoader.save(config, Path("config.json"))
    return config
# Example usage
if __name__ == "__main__":
    # Test configuration loading
    print("Testing configuration system...")
    print()
    # Test 1: Load with defaults
    print("Test 1: Default configuration")
    config = get_config()
    print(json.dumps(config.to_dict(), indent=2))
    print()
    # Test 2: Auto-detect paths
    print("Test 2: Auto-detect paths")
    vocab = PathDetector.find_vocab_file()
    contracts = PathDetector.find_contracts_dir()
    print(f"Vocab file: {vocab}")
    print(f"Contracts dir: {contracts}")
    print()
    # Test 3: Interactive setup
    print("Test 3: Interactive setup")
    config = setup_config_interactive()
    print("\nFinal configuration:")
    print(json.dumps(config.to_dict(), indent=2))