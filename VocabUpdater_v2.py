import json
import logging
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Set, Tuple, Optional
from collections import Counter
import tempfile
import shutil
import os
logger = logging.getLogger(__name__)
class VocabUpdater:
    """
    Quản lý dynamic vocabulary expansion với IMMEDIATE PERSISTENCE.
    Key improvement: Tokens are saved to disk IMMEDIATELY after promotion,
    ensuring no data loss even if process crashes.
    Mechanism:
    1. Token mới không có trong TOKEN → check frequency
    2. Nếu đủ min_freq → lấy 1 token từ WAITING
    3. Xóa token đó khỏi WAITING
    4. Thêm token mới vào TOKEN với cùng index
    5. SAVE TO DISK (if auto_save enabled)
    6. Map token về index này
    """
    def __init__(
        self,
        vocab_path: str = "vocab.json",
        min_freq: int = 20,
        auto_save: bool = True,
        backup_on_update: bool = True,
        save_interval: int = 1
    ):
        self.vocab_path = Path(vocab_path)
        self.min_freq = min_freq
        self.auto_save = auto_save
        self.backup_on_update = backup_on_update
        self.save_interval = save_interval
        # Main structures
        self.metadata = {}
        self.token_to_id = {}  # TOKEN section: token → id
        self.waiting_to_id = {}  # WAITING section: waiting_token → id
        self.id_to_token = {}  # Reverse mapping: id → token
        # Tracking
        self.token_counts = Counter()  # Track frequencies of new tokens
        self.pending_tokens = set()  # Tokens waiting to be promoted
        # Statistics
        self.stats = {
            'tokens_promoted': 0,
            'waiting_consumed': 0,
            'update_count': 0,
            'last_update': None,
            'saves_performed': 0,
            'last_save': None
        }
        # Counter for interval-based saving
        self.promotions_since_save = 0
        # Load vocab
        self._load_vocab()
        # Log save strategy
        if self.auto_save:
            logger.info(f" Auto-save ENABLED: saving every {self.save_interval} promotion(s)")
        else:
            logger.info("  Auto-save DISABLED: must call save() manually")
    def _load_vocab(self):
        """Load vocab từ file"""
        if not self.vocab_path.exists():
            raise FileNotFoundError(f"Vocab file không tồn tại: {self.vocab_path}")
        try:
            with open(self.vocab_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            # Validate structure
            if not all(key in data for key in ['metadata', 'TOKEN', 'WAITING']):
                raise ValueError("Vocab structure không đúng, cần có metadata, TOKEN, WAITING")
            # Load sections
            self.metadata = data['metadata']
            persisted = self.metadata.get('updater_stats', {})
            self.persisted_updater_stats = {
                'tokens_promoted': int(persisted.get('tokens_promoted', 0) or 0),
                'waiting_consumed': int(persisted.get('waiting_consumed', 0) or 0),
                'update_count': int(persisted.get('update_count', 0) or 0),
                'saves_performed': int(persisted.get('saves_performed', 0) or 0),
            }
            self.token_to_id = data['TOKEN']
            self.waiting_to_id = data['WAITING']
            # Build reverse mapping
            self.id_to_token = {v: k for k, v in self.token_to_id.items()}
            logger.info(f" Loaded vocab: {len(self.token_to_id):,} tokens, "
                       f"{len(self.waiting_to_id):,} waiting tokens")
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON in vocab file: {e}")
        except Exception as e:
            raise RuntimeError(f"Error loading vocab: {e}")
    def _create_backup(self):
        """Tạo backup của vocab hiện tại"""
        if not self.backup_on_update:
            return
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        backup_path = self.vocab_path.parent / f"{self.vocab_path.stem}_backup_{timestamp}.json"
        try:
            # Use shutil for atomic copy
            shutil.copy2(self.vocab_path, backup_path)
            logger.info(f" Backup created: {backup_path.name}")
        except Exception as e:
            logger.warning(f"Failed to create backup: {e}")
    def get_token_id(self, token: str) -> Optional[int]:
        """
        Lấy ID của token. Trả về None nếu không tồn tại.
        Args:
            token: Token cần lookup
        Returns:
            Token ID hoặc None
        """
        return self.token_to_id.get(token)
    def is_in_vocab(self, token: str) -> bool:
        """Kiểm tra token có trong vocab không"""
        return token in self.token_to_id
    def track_token(self, token: str) -> int:
        """
        Track một token mới. Tăng counter và trả về ID hiện tại.
        Nếu token chưa có trong vocab, trả về -1.
        Args:
            token: Token cần track
        Returns:
            Token ID nếu có trong vocab, -1 nếu chưa có
        """
        # Nếu đã có trong vocab, trả về ID
        if token in self.token_to_id:
            return self.token_to_id[token]
        # Track frequency
        self.token_counts[token] += 1
        # Check nếu đủ frequency để promote
        if self.token_counts[token] >= self.min_freq:
            self.pending_tokens.add(token)
        return -1
    def can_promote_token(self, token: str) -> bool:
        """
        Kiểm tra token có thể được promote không.
        Args:
            token: Token cần kiểm tra
        Returns:
            True nếu có thể promote
        """
        # Check frequency
        if self.token_counts[token] < self.min_freq:
            return False
        # Check có WAITING tokens không
        if len(self.waiting_to_id) == 0:
            logger.warning("  Không còn WAITING tokens để promote!")
            return False
        return True
    def promote_token(self, token: str) -> Tuple[bool, Optional[int]]:
        """
        Promote token từ pending sang vocab chính.
        Now saves to disk after promotion!
        Process:
        1. Lấy 1 WAITING token (ví dụ: "token_00001" với ID 10000)
        2. Xóa WAITING token này
        3. Thêm token mới vào TOKEN với ID 10000
        4. Update reverse mapping
        5. SAVE TO DISK (if auto_save enabled)
        Args:
            token: Token cần promote
        Returns:
            (success: bool, token_id: Optional[int])
        """
        # Validate
        if token in self.token_to_id:
            logger.warning(f"Token '{token}' đã có trong vocab")
            return False, self.token_to_id[token]
        if not self.can_promote_token(token):
            return False, None
        # Consume the lowest WAITING ID deterministically.  Dict insertion
        # order is an implementation detail of the artifact and must not make
        # equal-frequency promotions produce different vocabularies.
        waiting_token, waiting_id = min(
            self.waiting_to_id.items(), key=lambda item: (item[1], item[0])
        )
        # Remove from WAITING
        del self.waiting_to_id[waiting_token]
        # Add to TOKEN với cùng ID
        self.token_to_id[token] = waiting_id
        self.id_to_token[waiting_id] = token
        # Update stats
        self.stats['tokens_promoted'] += 1
        self.stats['waiting_consumed'] += 1
        self.pending_tokens.discard(token)
        # Increment promotion counter
        self.promotions_since_save += 1
        logger.info(f" Promoted '{token}' → ID {waiting_id} (was '{waiting_token}')")
        #  AUTO-SAVE AFTER PROMOTION 
        if self.auto_save:
            # Check if we should save based on interval
            if self.promotions_since_save >= self.save_interval:
                try:
                    self._save_atomic()
                    self.promotions_since_save = 0
                    logger.debug(f" Auto-saved after {self.save_interval} promotion(s)")
                except Exception as e:
                    logger.error(f" Auto-save failed: {e}")
                    # Don't raise - allow program to continue
        return True, waiting_id
    def batch_promote_pending(self, max_promotions: Optional[int] = None) -> Dict[str, int]:
        """
        Promote tất cả pending tokens (hoặc max_promotions tokens).
        Args:
            max_promotions: Số lượng tối đa tokens cần promote. None = tất cả.
        Returns:
            Dict mapping promoted tokens → their IDs
        """
        promoted = {}
        # Sort by frequency (descending)
        sorted_pending = sorted(
            self.pending_tokens,
            key=lambda t: (-self.token_counts[t], t)
        )
        if max_promotions:
            sorted_pending = sorted_pending[:max_promotions]
        for token in sorted_pending:
            success, token_id = self.promote_token(token)
            if success:
                promoted[token] = token_id
            else:
                break  # Hết WAITING tokens
        if promoted:
            logger.info(f" Batch promoted {len(promoted):,} tokens")
            # Note: Individual promotes already saved if auto_save=True
            # But we force one final save to ensure consistency
            if self.auto_save and self.promotions_since_save > 0:
                try:
                    self._save_atomic()
                    self.promotions_since_save = 0
                except Exception as e:
                    logger.error(f"Failed to save after batch promotion: {e}")
        return promoted
    def update_from_token_sequences(
        self,
        token_sequences: List[List[str]],
        auto_promote: bool = True
    ) -> Dict[str, int]:
        """
        Update vocab từ danh sách token sequences.
        Args:
            token_sequences: List of token lists
            auto_promote: Tự động promote tokens đủ frequency
        Returns:
            Dict mapping: token → ID (including newly promoted)
        """
        # Track all tokens
        for tokens in token_sequences:
            for token in tokens:
                self.track_token(token)
        # Auto promote nếu enabled
        promoted = {}
        if auto_promote:
            promoted = self.batch_promote_pending()
        # Build full mapping (existing + promoted)
        mapping = self.token_to_id.copy()
        return mapping
    def get_mapping(self, tokens: Set[str]) -> Dict[str, int]:
        """
        Lấy mapping cho một set tokens.
        Tokens không có trong vocab sẽ không có trong mapping.
        Args:
            tokens: Set of tokens cần mapping
        Returns:
            Dict: token → ID
        """
        return {
            token: self.token_to_id[token]
            for token in tokens
            if token in self.token_to_id
        }
    def encode_tokens(self, tokens: List[str], unk_id: int = 1) -> List[int]:
        """
        Encode tokens sang IDs.
        Tokens không có trong vocab → unk_id.
        Args:
            tokens: List of tokens
            unk_id: ID cho unknown tokens (default: 1 = <unk>)
        Returns:
            List of IDs
        """
        return [
            self.token_to_id.get(token, unk_id)
            for token in tokens
        ]
    def decode_ids(self, ids: List[int]) -> List[str]:
        """
        Decode IDs sang tokens.
        Args:
            ids: List of IDs
        Returns:
            List of tokens
        """
        return [
            self.id_to_token.get(id, '<unk>')
            for id in ids
        ]
    def _save_atomic(self):
        """
            Atomic save with temp file + rename.
        Prevents corruption if process crashes during write.
        """
        # Create backup nếu có updates quan trọng
        if self.stats['tokens_promoted'] > 0:
            self._create_backup()
        # Update metadata
        self.metadata['total_tokens'] = len(self.token_to_id)
        self.metadata['token_count'] = len(self.token_to_id)
        self.metadata['waiting_count'] = len(self.waiting_to_id)
        self.metadata['last_updated'] = datetime.now().isoformat()
        # Add stats to metadata
        if 'updater_stats' not in self.metadata:
            self.metadata['updater_stats'] = {}
        base_stats = getattr(self, 'persisted_updater_stats', {})
        self.metadata['updater_stats'].update({
            'tokens_promoted': base_stats.get('tokens_promoted', 0) + self.stats['tokens_promoted'],
            'waiting_consumed': base_stats.get('waiting_consumed', 0) + self.stats['waiting_consumed'],
            'update_count': base_stats.get('update_count', 0) + self.stats['update_count'] + 1,
            'last_update': datetime.now().isoformat(),
            'saves_performed': base_stats.get('saves_performed', 0) + self.stats['saves_performed'] + 1,
        })
        # Reconstruct data
        data = {
            'metadata': self.metadata,
            'TOKEN': self.token_to_id,
            'WAITING': self.waiting_to_id
        }
        # Write to temp file first
        try:
            # Create temp file in same directory as target
            temp_fd, temp_path = tempfile.mkstemp(
                dir=self.vocab_path.parent,
                prefix='.vocab_tmp_',
                suffix='.json'
            )
            try:
                # Write to temp file
                with os.fdopen(temp_fd, 'w', encoding='utf-8') as f:
                    json.dump(data, f, indent=2, ensure_ascii=False)
                # os.replace atomically replaces an existing file when source
                # and destination are on the same filesystem.  Unlinking the
                # target first created a crash window with no vocab file.
                os.replace(temp_path, self.vocab_path)
                # Update stats
                self.stats['update_count'] += 1
                self.stats['last_update'] = datetime.now().isoformat()
                self.stats['saves_performed'] += 1
                self.stats['last_save'] = datetime.now().isoformat()
                logger.debug(f" Vocab saved: {self.vocab_path.name}")
                logger.debug(f"   TOKEN: {len(self.token_to_id):,}, "
                           f"WAITING: {len(self.waiting_to_id):,}")
            except Exception as e:
                # Clean up temp file on error
                try:
                    Path(temp_path).unlink()
                except:
                    pass
                raise e
        except Exception as e:
            logger.error(f"Failed to save vocab: {e}")
            raise
    def save(self):
        """
        Public save method - delegates to atomic save.
        """
        self._save_atomic()
        logger.info(f" Vocab saved: {self.vocab_path}")
        logger.info(f"   Tokens: {len(self.token_to_id):,}, "
                   f"Waiting: {len(self.waiting_to_id):,}")
    def get_statistics(self) -> Dict:
        """Lấy statistics về vocab và update process"""
        return {
            'vocab_size': len(self.token_to_id),
            'waiting_tokens': len(self.waiting_to_id),
            'pending_tokens': len(self.pending_tokens),
            'tokens_promoted': self.stats['tokens_promoted'],
            'waiting_consumed': self.stats['waiting_consumed'],
            'update_count': self.stats['update_count'],
            'last_update': self.stats['last_update'],
            'saves_performed': self.stats.get('saves_performed', 0),
            'last_save': self.stats.get('last_save', None),
            'promotions_since_save': self.promotions_since_save,
            'top_pending': [
                (token, count)
                for token, count in self.token_counts.most_common(10)
                if token in self.pending_tokens
            ]
        }
    def print_statistics(self):
        """In statistics ra console"""
        stats = self.get_statistics()
        print("\n" + "="*80)
        print(" VOCAB UPDATER STATISTICS")
        print("="*80)
        print(f"Vocab size:        {stats['vocab_size']:,}")
        print(f"Waiting tokens:    {stats['waiting_tokens']:,}")
        print(f"Pending tokens:    {stats['pending_tokens']:,}")
        print(f"Tokens promoted:   {stats['tokens_promoted']:,}")
        print(f"Waiting consumed:  {stats['waiting_consumed']:,}")
        print(f"Update count:      {stats['update_count']:,}")
        print(f"Saves performed:   {stats['saves_performed']:,}")
        print(f"Last update:       {stats['last_update']}")
        print(f"Last save:         {stats['last_save']}")
        if self.auto_save:
            print(f"\n Auto-save: ENABLED (interval: {self.save_interval})")
            print(f"   Promotions since last save: {stats['promotions_since_save']}")
        else:
            print(f"\n  Auto-save: DISABLED")
        if stats['top_pending']:
            print("\n Top Pending Tokens (ready to promote):")
            for i, (token, count) in enumerate(stats['top_pending'], 1):
                print(f"  {i:2d}. '{token}': {count:,} occurrences")
        print("="*80)
# TESTING & VALIDATION
def validate_vocab_file(vocab_path: str) -> bool:
    """
    Validate that vocab file is correctly saved.
    Returns:
        True if valid, False otherwise
    """
    try:
        with open(vocab_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        # Check structure
        required_keys = ['metadata', 'TOKEN', 'WAITING']
        if not all(key in data for key in required_keys):
            logger.error(f" Missing keys in vocab file")
            return False
        # Check metadata
        meta = data['metadata']
        token_count = len(data['TOKEN'])
        waiting_count = len(data['WAITING'])
        if meta['token_count'] != token_count:
            logger.error(f" Metadata mismatch: token_count {meta['token_count']} != actual {token_count}")
            return False
        if meta['waiting_count'] != waiting_count:
            logger.error(f" Metadata mismatch: waiting_count {meta['waiting_count']} != actual {waiting_count}")
            return False
        logger.info(f" Vocab file validation passed")
        logger.info(f"   TOKEN: {token_count:,}, WAITING: {waiting_count:,}")
        return True
    except Exception as e:
        logger.error(f" Validation failed: {e}")
        return False
# EXAMPLE USAGE
if __name__ == "__main__":
    import os
    # Setup logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s'
    )
    print("\n" + "="*80)
    print(" TESTING VOCABUPDATER v2 - FIXED VERSION")
    print("="*80)
    # Test with actual vocab file if available
    test_vocab_path = "vocab_v7_final.json"
    if not os.path.exists(test_vocab_path):
        print(f"\n  {test_vocab_path} not found")
        print("   Please provide a valid vocab file to test")
        exit(1)
    print(f"\n Testing with: {test_vocab_path}\n")
    # Test 1: Basic initialization
    print("TEST 1: Initialization")
    print("-" * 80)
    try:
        updater = VocabUpdater(
            vocab_path=test_vocab_path,
            min_freq=5,  # Lower for testing
            auto_save=True,  #  Enable auto-save
            save_interval=1  #  Save after every promotion
        )
        print(" Initialization successful\n")
    except Exception as e:
        print(f" Initialization failed: {e}\n")
        exit(1)
    # Test 2: Track and promote tokens
    print("TEST 2: Token Promotion with Auto-Save")
    print("-" * 80)
    test_tokens = ["TEST_TOKEN_A", "TEST_TOKEN_B", "TEST_TOKEN_C"]
    for token in test_tokens:
        print(f"\nTesting token: '{token}'")
        # Track token multiple times to reach min_freq
        for i in range(6):
            result = updater.track_token(token)
            print(f"  Track #{i+1}: {result}")
        # Check if can promote
        can_promote = updater.can_promote_token(token)
        print(f"  Can promote: {can_promote}")
        if can_promote:
            success, token_id = updater.promote_token(token)
            print(f"   Promoted: {success}, ID: {token_id}")
            #  Verify token is in vocab
            if token in updater.token_to_id:
                print(f"   Token in vocab (RAM): ID = {updater.token_to_id[token]}")
            else:
                print(f"   Token NOT in vocab (RAM)")
            #  Verify file was saved
            print(f"   Validating saved file...")
            if validate_vocab_file(test_vocab_path):
                # Check if token exists in saved file
                with open(test_vocab_path, 'r') as f:
                    saved_data = json.load(f)
                if token in saved_data['TOKEN']:
                    print(f"   Token in saved file: ID = {saved_data['TOKEN'][token]}")
                else:
                    print(f"   Token NOT in saved file")
    # Test 3: Statistics
    print("\n" + "="*80)
    print("TEST 3: Final Statistics")
    print("="*80)
    updater.print_statistics()
    print("\n" + "="*80)
    print(" ALL TESTS COMPLETED")
    print("="*80)