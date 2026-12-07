import logging
import os
import random
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
import torch.optim as optim
from torch.utils.data import DataLoader, Dataset, WeightedRandomSampler
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
import matplotlib.pyplot as plt
import seaborn as sns
from tqdm import tqdm
from datetime import datetime
from torch.amp import GradScaler, autocast
import math

# TensorBoard disabled — protobuf/tensorboard version conflict on Python 3.12
# causes 'MessageFactory' errors that spam console and slow training ~3x.
# To re-enable: fix with `pip install protobuf==3.20.3 tensorboard --upgrade`
# then uncomment the import below.
# try:
#     from torch.utils.tensorboard import SummaryWriter
#     TENSORBOARD_AVAILABLE = True
# except ImportError:
#     TENSORBOARD_AVAILABLE = False
TENSORBOARD_AVAILABLE = False

# FIX #9: Removed CUDA_LAUNCH_BLOCKING=1 (slows training significantly)
# Only uncomment for debugging NaN/CUDA errors:
# os.environ["CUDA_LAUNCH_BLOCKING"] = "1"

# =============================================================================
# FOCAL LOSS - For handling class imbalance
# =============================================================================
class FocalLoss(nn.Module):
    """
    Focal Loss with label smoothing support.
    
    Paper: Focal Loss for Dense Object Detection (Lin et al., 2017)
    
    FIX v4.1: Uses F.cross_entropy for CE component, which:
      - Supports label_smoothing natively (v3 had NO smoothing in focal path)
      - Is numerically more stable (log-sum-exp trick)
      - Avoids manual softmax + log which can underflow in fp16
    
    Formula: FL(p_t) = -alpha_t * (1 - p_t)^gamma * CE(inputs, targets)
    
    FIX v4.2: When WeightedRandomSampler is used, alpha should be None
    because data is already class-balanced at the sampling level.
    Double-weighting (sampler + alpha) hurts majority class performance.
    """
    def __init__(self, alpha=None, gamma=2.0, label_smoothing=0.0, 
                 reduction='mean'):
        """
        Args:
            alpha: Class weights tensor (num_classes,), or None for uniform.
                   Set to None when using WeightedRandomSampler.
            gamma: Focusing parameter. 0 = regular CE, 2 = strong focus.
            label_smoothing: Label smoothing factor [0, 1). 0.1 recommended.
            reduction: 'mean', 'sum', or 'none'
        """
        super().__init__()
        self.alpha = alpha
        self.gamma = gamma
        self.label_smoothing = label_smoothing
        self.reduction = reduction
    
    def forward(self, inputs, targets):
        """
        Args:
            inputs: (B, num_classes) - logits
            targets: (B,) - class indices
        """
        # Use PyTorch's stable CE with label smoothing (per-sample, no reduction)
        ce_loss = F.cross_entropy(
            inputs, targets, reduction='none',
            label_smoothing=self.label_smoothing
        )
        
        # Compute p_t for focal weighting
        probs = F.softmax(inputs.detach(), dim=1)  # detach: focal weight is not differentiable target
        pt = probs.gather(1, targets.unsqueeze(1)).squeeze(1)
        focal_weight = (1 - pt) ** self.gamma
        
        # Apply alpha (class weights) if provided
        if self.alpha is not None:
            alpha_weight = self.alpha.gather(0, targets)
            loss = alpha_weight * focal_weight * ce_loss
        else:
            loss = focal_weight * ce_loss
        
        if self.reduction == 'mean':
            return loss.mean()
        elif self.reduction == 'sum':
            return loss.sum()
        else:
            return loss


# =============================================================================
# ADAPTIVE FOCAL LOSS - Dynamic gamma based on class difficulty
# =============================================================================
class AdaptiveFocalLoss(nn.Module):
    """
    Adaptive Focal Loss - adjusts gamma based on class difficulty.
    
    Classes with lower frequency get higher gamma (more focus on hard examples).
    
    FIX v4.6: Updated to use F.cross_entropy + label_smoothing (consistent
    with FocalLoss v4.1). Previous version used manual softmax + log which
    had no label smoothing and was less numerically stable under AMP.
    """
    def __init__(self, class_counts, gamma_base=2.0, gamma_max=4.0, 
                 label_smoothing=0.0, reduction='mean'):
        super().__init__()
        self.gamma_base = gamma_base
        self.gamma_max = gamma_max
        self.label_smoothing = label_smoothing
        self.reduction = reduction
        
        # Compute dynamic gamma for each class based on class frequency
        total = class_counts.sum()
        class_freq = class_counts / total
        # Lower frequency classes get higher gamma
        self.register_buffer('dynamic_gamma', 
                            gamma_base + (gamma_max - gamma_base) * (1 - class_freq))
    
    def forward(self, inputs, targets):
        # Use PyTorch's stable CE with label smoothing
        ce_loss = F.cross_entropy(
            inputs, targets, reduction='none',
            label_smoothing=self.label_smoothing
        )
        
        # Compute p_t for focal weighting
        probs = F.softmax(inputs.detach(), dim=1)
        pt = probs.gather(1, targets.unsqueeze(1)).squeeze(1)
        
        # Get dynamic gamma for each sample based on its class
        gamma = self.dynamic_gamma.gather(0, targets)
        focal_weight = (1 - pt) ** gamma
        
        loss = focal_weight * ce_loss
        
        if self.reduction == 'mean':
            return loss.mean()
        elif self.reduction == 'sum':
            return loss.sum()
        else:
            return loss


# =============================================================================
# FIX 2.1: REPRODUCIBILITY — seed everything
# =============================================================================
def set_seed(seed=42):
    """Set seed for full reproducibility across all libraries."""
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    torch.cuda.manual_seed_all(seed)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False
    os.environ['PYTHONHASHSEED'] = str(seed)

# =============================================================================
# LOGGING
# =============================================================================
def setup_logger():
    logger = logging.getLogger(__name__)
    logger.setLevel(logging.INFO)
    formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
    os.makedirs("logs", exist_ok=True)
    file_handler = logging.FileHandler(
        f"logs/training_bilinear_fft_rope_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log", 
        encoding='utf-8'
    )
    file_handler.setFormatter(formatter)
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    logger.handlers = []
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    return logger

# =============================================================================
# CONFIG
# =============================================================================
class Config:
    def __init__(self):
        # Data paths
        self.metadata_path = "/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset/outputs/processed_metadata.pt"
        self.model_save_path = "/home/deployer/Desktop/projectAI/buildVocab/trainning/mlflow/outputs/best_model127class.pt"
        # 2026-11-10: mac dinh train tren file da dedup + group split (file U
        # near-dup) do run_full_pipeline.sh sinh ra, KHONG phai processed_data.pt
        # tho cua pre_data7 (split chi group theo ten file, con leak near-dup).
        # Ghi de bang bien moi truong VULN_DATA_PATH / VULN_METADATA_PATH.
        self.metadata_path = os.environ.get("VULN_METADATA_PATH", self.metadata_path)
        self.data_path = os.environ.get(
            "VULN_DATA_PATH",
            "/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset/outputs/processed_data_dedup_groupsplit.pt")
        
        # Model architecture
        self.vocab_size = None
        self.max_length = 1024
        self.num_classes = 12
        # FIX v5_2.3: Default to None — will be set from metadata or auto-detected from data
        # Previously hardcoded 13, but metadata may return 18, causing a spurious warning.
        self.num_aux_features = None
        self.selected_aux_indices = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]
        self.selected_aux_names = [
            'sequence_length',
            'sliced_code_length',
            'struct_num_tokens',
            'struct_num_functions',
            'struct_num_modifiers',
            'struct_num_events',
            'struct_has_constructor',
            'struct_has_fallback',
            'graph_total_functions',
            'graph_avg_calls_per_function',
            'graph_has_cycles',
            'graph_max_propagation_depth',
            'graph_cyclomatic_complexity' 
        ]
        
        # === Architecture: 3-Head Bilinear + FFT + RoPE ===
        self.embedding_dim = 256
        self.num_bilinear_heads = 3
        self.num_attn_sub_heads = 2
        self.num_layers = 4
        self.dropout = 0.2
        self.fft_gate_init_bias = -2.0
        
        # RoPE config
        self.rope_base = 10000.0      # Base frequency for RoPE
        self.rope_scaling = None       # None = no scaling, or float for NTK-aware scaling
        
        # Aux projection
        self.aux_projection_dim = 64
        
        # Training
        self.seed = 42                    # FIX 2.1: reproducibility
        self.batch_size = 16
        self.num_epochs = 20
        self.accum_steps = 8
        self.learning_rate = 6e-5 
        self.weight_decay = 1e-4
        self.warmup_steps = 200          # FIX 2.2: step-based warmup (not epoch)
        self.max_grad_norm = 1.0
        self.use_weighted_loss = True
        self.class_weights = None
        self.label_smoothing = 0.05      # FIX v5.1: reduced from 0.1
        
        # =================================================================
        # FIX v5.3: IMBALANCE STRATEGY — choose ONE, not both
        #
        # OPTION A (DEFAULT — recommended for stability):
        #   Sampler handles imbalance → loss is standard CE
        #   self.use_weighted_sampler = True
        #   self.loss_type = 'cross_entropy'
        #
        # OPTION B (research — for paper comparison):
        #   No sampler → Focal Loss handles imbalance via alpha + gamma
        #   self.use_weighted_sampler = False
        #   self.loss_type = 'focal'
        #
        # WHY NOT BOTH: Sampler rebalances class exposure, Focal reweights
        # loss by difficulty. Combined = double-penalizing majority classes
        # → majority underfit (Class 2 F1=0.054 in v4).
        # =================================================================
        
        # ── OPTION A: Sampler + CE (default) ──
        self.use_weighted_sampler = True
        self.sampler_weight_mode = 'sqrt'  # 'sqrt' (gentle), 'inverse' (aggressive), 'log' (very gentle)
        self.loss_type = 'cross_entropy'
        self.focal_gamma = 1.5             # Only used if loss_type='focal'
        
        # ── To switch to OPTION B, uncomment below: ──
        # self.use_weighted_sampler = False
        # self.loss_type = 'focal'
        # self.focal_gamma = 2.0           # Higher gamma OK without sampler
        
        self.loss_configs_path = None      # Auto-detect from data_path directory
        self.num_workers = 2
        self.pin_memory = True
        
        # Special tokens
        self.special_tokens = {
            "<pad>": 0, "<unk>": 1, "<sos>": 2, "<eos>": 3, "<mask>": 4
        }
        
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        
        # FIX 2.1: Set seed FIRST for reproducibility
        set_seed(self.seed)
        
        self.logger = setup_logger()
        self.load_metadata()
        self.verify_feature_mapping()

    def verify_feature_mapping(self):
        if len(self.selected_aux_indices) != len(self.selected_aux_names):
            raise ValueError(
                f" FEATURE MISMATCH: {len(self.selected_aux_indices)} indices "
                f"but {len(self.selected_aux_names)} names!"
            )
        # FIX v5_2.3: Skip index range check if num_aux_features not yet known
        if self.num_aux_features is not None:
            max_idx = max(self.selected_aux_indices)
            if max_idx >= self.num_aux_features:
                raise ValueError(
                    f" INVALID INDEX: Index {max_idx} exceeds max "
                    f"({self.num_aux_features - 1})"
                )
        if len(self.selected_aux_indices) != len(set(self.selected_aux_indices)):
            raise ValueError(" DUPLICATE INDICES detected in selected_aux_indices!")
        
        self.logger.info("\n" + "="*80)
        self.logger.info(" FEATURE MAPPING VERIFICATION")
        self.logger.info("="*80)
        self.logger.info(f"Selected {len(self.selected_aux_indices)} features"
                         f"{f' from {self.num_aux_features} total' if self.num_aux_features else ''}:")
        for idx, name in zip(self.selected_aux_indices, self.selected_aux_names):
            self.logger.info(f"   [{idx:2d}] -> {name}")
        self.logger.info("="*80 + "\n")

    def load_metadata(self):
        try:
            metadata = torch.load(self.metadata_path, weights_only=False)
            config = metadata['config']
            self.vocab_size = config['vocab_size']
            self.max_length = config['max_len']
            self.num_classes = config['num_classes']
            if 'num_aux_features' in config:
                self.num_aux_features = config['num_aux_features']
            else:
                # Will be auto-detected from actual data in load_data()
                self.logger.info("'num_aux_features' not in metadata, will auto-detect from data")
            
            self.logger.info(f"Loaded metadata:")
            self.logger.info(f"  Vocab size: {self.vocab_size:,}")
            self.logger.info(f"  Max length: {self.max_length:,}")
            self.logger.info(f"  Num classes: {self.num_classes}")
            self.logger.info(f"  Total aux features: {self.num_aux_features or 'auto-detect'}")
            self.logger.info(f"  Selected aux features: {len(self.selected_aux_names)}")
            self.logger.info(f"Model architecture (3-Head Bilinear + FFT + RoPE):")
            self.logger.info(f"  Embedding dim: {self.embedding_dim}")
            self.logger.info(f"  Bilinear heads: {self.num_bilinear_heads}")
            self.logger.info(f"  Sub-heads per bilinear head: {self.num_attn_sub_heads}")
            self.logger.info(f"  Num layers: {self.num_layers}")
            self.logger.info(f"  Positional encoding: RoPE (base={self.rope_base})")
            self.logger.info(f"  Aux projection dim: {self.aux_projection_dim}")
            self.logger.info(f"Training hyperparameters:")
            self.logger.info(f"  Batch size: {self.batch_size}")
            self.logger.info(f"  Accumulation steps: {self.accum_steps}")
            self.logger.info(f"  Effective batch: {self.batch_size * self.accum_steps}")
            self.logger.info(f"  Weighted loss: {self.use_weighted_loss}")
        except Exception as e:
            self.logger.error(f"Failed to load metadata: {e}")
            raise

    def update_config(self, params):
        for key, value in params.items():
            if hasattr(self, key):
                setattr(self, key, value)
        self.logger.info(f"Updated config: {params}")

    # =========================================================================
    # FIX #7: Improved class weight computation
    # Old: counts.sum() / (counts + 1e-6) → explodes if any count == 0
    # New: counts.sum() / (num_classes * counts.clamp(min=1)) → bounded
    # =========================================================================
    def compute_class_weights(self, labels):
        num_classes = self.num_classes
        if not isinstance(labels, torch.Tensor):
            labels = torch.tensor(labels, dtype=torch.long)
        else:
            labels = labels.long()
        counts = torch.bincount(labels, minlength=num_classes).float()
        
        # Log class distribution for diagnostics
        self.logger.info("Class distribution:")
        for i in range(num_classes):
            pct = 100.0 * counts[i] / counts.sum()
            self.logger.info(f"  Class {i}: {int(counts[i]):>8,} samples ({pct:.1f}%)")
        
        # FIX: Use balanced formula — avoids explosion when counts are tiny
        weights = counts.sum() / (num_classes * counts.clamp(min=1))
        # Cap extreme weights to prevent gradient explosion on rare classes
        max_weight = 10.0
        weights = weights.clamp(max=max_weight)
        weights = weights / weights.mean()  # Re-normalize so mean == 1
        
        self.logger.info(f"Class weights (capped at {max_weight}x): {weights.tolist()}")
        return weights
    
    # =========================================================================
    # FIX #3.1: Compute Focal Loss alpha weights (dynamic based on class frequency)
    # Classes with fewer samples get higher alpha (more weight)
    # =========================================================================
    def compute_focal_alpha(self, labels):
        """Compute alpha weights for Focal Loss based on class frequency."""
        num_classes = self.num_classes
        if not isinstance(labels, torch.Tensor):
            labels = torch.tensor(labels, dtype=torch.long)
        else:
            labels = labels.long()
        counts = torch.bincount(labels, minlength=num_classes).float()
        
        # Inverse frequency weighting
        alpha = counts.sum() / (num_classes * counts.clamp(min=1))
        alpha = alpha / alpha.mean()  # Normalize
        
        self.logger.info(f"Focal Loss alpha weights: {alpha.tolist()}")
        return alpha

# =============================================================================
# DATASET
# =============================================================================
class VulnDataset(Dataset):
    def __init__(self, sequences, auxiliary, labels, selected_indices=None):
        # Convert numpy → torch if needed, then ensure correct dtype
        if not isinstance(sequences, torch.Tensor):
            sequences = torch.tensor(sequences)
        self.sequences = sequences.long()
        
        if not isinstance(auxiliary, torch.Tensor):
            auxiliary = torch.tensor(auxiliary)
        if selected_indices is not None:
            self.auxiliary = auxiliary[:, selected_indices].float()
        else:
            self.auxiliary = auxiliary.float()
        
        if not isinstance(labels, torch.Tensor):
            labels = torch.tensor(labels)
        self.labels = labels.long()

    def __len__(self):
        return len(self.labels)

    def __getitem__(self, idx):
        return {
            'sequences': self.sequences[idx],
            'auxiliary': self.auxiliary[idx],
            'labels': self.labels[idx]
        }

# =============================================================================
# ROTARY POSITIONAL EMBEDDING (RoPE) — Section 7.3 of survey
# =============================================================================
class RotaryPositionalEmbedding(nn.Module):
    """
    RoPE: Rotary Positional Embedding
    
    Thay thế sinusoidal additive PE bằng multiplicative rotation.
    
    Nguyên lý:
        q'_i = R(i) · q_i      (xoay query theo vị trí i)
        k'_j = R(j) · k_j      (xoay key theo vị trí j)
        q'_i · k'_j = q_i · R(i-j) · k_j   (tích vô hướng chỉ phụ thuộc vị trí tương đối)
    
    Ưu điểm so với sinusoidal PE:
        1. Encode vị trí TƯƠNG ĐỐI trực tiếp vào attention scores
        2. Không cần cộng vào embedding (không pha trộn content + position)
        3. Tốt hơn cho length generalization
        4. Tương thích với bilinear attention: xoay Q và K trước khi nhân với A
    
    Cách hoạt động:
        - Chia embedding thành cặp (x_2i, x_{2i+1})
        - Mỗi cặp được xoay một góc θ_i * position
        - θ_i = 1 / (base^(2i/d)) — tần số giảm dần theo chiều
    
    Args:
        dim: Chiều của head (sub_head_dim, e.g. 43 or 42)
        max_seq_len: Chiều dài sequence tối đa
        base: Base frequency (default 10000)
        scaling: Optional NTK-aware scaling factor for long context
    """
    def __init__(self, dim, max_seq_len=2048, base=10000.0, scaling=None):
        super().__init__()
        self.dim = dim
        self.max_seq_len = max_seq_len
        self.base = base
        
        # Compute inverse frequencies: θ_i = 1 / (base^(2i/d))
        # For odd dim, we use dim//2 pairs + handle the leftover dimension
        self.half_dim = dim // 2
        
        # Optional NTK-aware scaling (Section 7.5)
        effective_base = base
        if scaling is not None and scaling > 1.0:
            # NTK-aware: scale the base frequency
            effective_base = base * (scaling ** (dim / (dim - 2)))
        
        inv_freq = 1.0 / (effective_base ** (torch.arange(0, self.half_dim, dtype=torch.float32) * 2.0 / dim))
        self.register_buffer('inv_freq', inv_freq)
        
        # Pre-compute cos/sin cache for efficiency
        self._build_cache(max_seq_len)
    
    def _build_cache(self, seq_len):
        """Pre-compute rotation matrices for positions 0..seq_len-1"""
        t = torch.arange(seq_len, dtype=torch.float32, device=self.inv_freq.device)
        # Outer product: (seq_len,) x (half_dim,) → (seq_len, half_dim)
        freqs = torch.outer(t, self.inv_freq)
        # Cache cos and sin: (seq_len, half_dim)
        # Use register_buffer on first call (from __init__), direct assign on re-builds
        if not hasattr(self, 'cos_cached'):
            self.register_buffer('cos_cached', freqs.cos(), persistent=False)
            self.register_buffer('sin_cached', freqs.sin(), persistent=False)
        else:
            self.cos_cached = freqs.cos()
            self.sin_cached = freqs.sin()
    
    def forward(self, q, k):
        """
        Apply rotary embeddings to Q and K.
        
        Args:
            q: (B, num_heads, N, head_dim) — query after projection + reshape
            k: (B, num_heads, N, head_dim) — key after projection + reshape
        
        Returns:
            q_rotated: (B, num_heads, N, head_dim)
            k_rotated: (B, num_heads, N, head_dim)
        """
        B, H, N, D = q.shape
        
        # Extend cache if needed (rare — only if seq_len > max_seq_len)
        if N > self.cos_cached.shape[0]:
            self._build_cache(N)
        
        # Get cos/sin for current sequence length
        # Buffers are on correct device after model.to(device)
        cos = self.cos_cached[:N]  # (N, half_dim)
        sin = self.sin_cached[:N]  # (N, half_dim)
        
        # Reshape for broadcasting: (1, 1, N, half_dim)
        cos = cos.unsqueeze(0).unsqueeze(0)
        sin = sin.unsqueeze(0).unsqueeze(0)
        
        # Apply rotation to Q and K
        q_rotated = self._apply_rotation(q, cos, sin)
        k_rotated = self._apply_rotation(k, cos, sin)
        
        return q_rotated, k_rotated
    
    def _apply_rotation(self, x, cos, sin):
        """
        Apply rotation to tensor x using INTERLEAVED pairs (standard RoPE layout).
        
        x shape: (B, H, N, D)
        cos/sin shape: (1, 1, N, half_dim) where half_dim = D // 2
        
        Interleaved pairs: rotate (x0,x1), (x2,x3), ..., (x_{2k}, x_{2k+1})
        where k = half_dim - 1.
        
        For each pair at position p:
            x_even' = x_even * cos(p·θ) - x_odd * sin(p·θ)
            x_odd'  = x_even * sin(p·θ) + x_odd * cos(p·θ)
        
        This is the standard layout used in LLaMA, Mistral, GPT-NeoX, etc.
        
        If D is odd, the last dimension passes through unchanged.
        """
        D = x.shape[-1]
        half = self.half_dim  # D // 2 = number of rotation pairs
        
        # Extract exactly half_dim pairs for rotation
        # x_pairs covers indices [0..2*half-1], x_pass covers [2*half..D-1]
        x_pairs = x[..., :2 * half]   # (B, H, N, 2*half) — the part to rotate
        x_pass  = x[..., 2 * half:]   # (B, H, N, 0 or 1) — leftover if D is odd
        
        # Interleaved split within the paired region
        x_even = x_pairs[..., 0::2]  # (B, H, N, half) — x0, x2, x4, ...
        x_odd  = x_pairs[..., 1::2]  # (B, H, N, half) — x1, x3, x5, ...
        
        # Apply 2D rotation to each (even, odd) pair
        x_even_rot = x_even * cos - x_odd * sin
        x_odd_rot  = x_even * sin + x_odd * cos
        
        # Interleave back: [x0', x1', x2', x3', ...]
        out = torch.stack([x_even_rot, x_odd_rot], dim=-1)  # (B, H, N, half, 2)
        out = out.flatten(-2)  # (B, H, N, 2*half)
        
        # Append unrotated remainder if D is odd
        if x_pass.shape[-1] > 0:
            out = torch.cat([out, x_pass], dim=-1)
        
        return out

# =============================================================================
# BILINEAR HEAD WITH RoPE
# =============================================================================
class BilinearHeadRoPE(nn.Module):
    """
    Bilinear attention head with RoPE integration.
    
    Improvement 1: k_proj riêng biệt (Q ≠ K) — đã có từ FFT version
    Improvement 2: RoPE thay sinusoidal PE — MỚI
    Improvement 3: Low-rank bilinear A = U·V^T — đã có từ FFT version
    
    RoPE integration vào bilinear attention:
    ┌────────────────────────────────────────────────────────────────┐
    │  Standard attention:                                          │
    │    scores = (RoPE(Q)) · (RoPE(K))^T / τ                     │
    │    → RoPE vào Q,K trước khi tính dot product                 │
    │    → q'·k' = q·R(i-j)·k → chỉ phụ thuộc vị trí tương đối   │
    │                                                               │
    │  Bilinear attention (ours):                                   │
    │    scores = (RoPE(Q)) · A · (RoPE(K))^T / τ                 │
    │    → RoPE vào Q,K trước bilinear product Q·A·K^T             │
    │    → Lưu ý: R(i)·Q · A · (R(j)·K)^T = Q·R(i)^T·A·R(j)·K^T │
    │      Khi A ≠ I, relative position property bị biến dạng qua  │
    │      A, KHÔNG pure như standard RoPE dot-product.             │
    │      Tuy nhiên A là learnable nên nó học cách adapt với       │
    │      rotated space — thực nghiệm vẫn cho kết quả tốt.        │
    └────────────────────────────────────────────────────────────────┘
    """
    def __init__(self, input_dim, head_dim, num_sub_heads=2, dropout=0.2,
                 use_low_rank=True, rank_ratio=0.5,
                 rope_base=10000.0, rope_scaling=None, max_seq_len=1024):
        super().__init__()
        self.input_dim = input_dim
        self.head_dim = head_dim
        self.num_sub_heads = num_sub_heads
        self.sub_head_dim = head_dim // num_sub_heads
        assert head_dim % num_sub_heads == 0, \
            f"head_dim={head_dim} must be divisible by num_sub_heads={num_sub_heads}"
        
        # Projections: Q, K, V riêng biệt (Improvement 1)
        self.q_proj = nn.Linear(input_dim, head_dim)
        self.k_proj = nn.Linear(input_dim, head_dim)
        self.v_proj = nn.Linear(input_dim, head_dim)
        
        # RoPE: one instance shared across sub-heads (Improvement 2)
        # Applied to sub_head_dim since that's the actual attention dimension
        self.rope = RotaryPositionalEmbedding(
            dim=self.sub_head_dim,
            max_seq_len=max_seq_len,
            base=rope_base,
            scaling=rope_scaling
        )
        
        # Low-rank bilinear matrix (Improvement 3)
        self.use_low_rank = use_low_rank
        if use_low_rank:
            rank = max(4, int(self.sub_head_dim * rank_ratio))
            self.A_U = nn.Parameter(torch.Tensor(num_sub_heads, self.sub_head_dim, rank))
            self.A_V = nn.Parameter(torch.Tensor(num_sub_heads, self.sub_head_dim, rank))
            nn.init.xavier_uniform_(self.A_U)
            nn.init.xavier_uniform_(self.A_V)
        else:
            self.A = nn.Parameter(torch.Tensor(num_sub_heads, self.sub_head_dim, self.sub_head_dim))
            nn.init.xavier_uniform_(self.A)
        
        # Learned temperature
        self.log_temperature = nn.Parameter(
            torch.full((num_sub_heads,), math.log(math.sqrt(self.sub_head_dim)))
        )
        
        self.dropout = nn.Dropout(dropout)
    
    def forward(self, x, mask=None):
        """
        x: (B, N, input_dim)
        mask: (B, 1, 1, N) — padding mask where 1=valid, 0=pad
        Returns: out (B, N, head_dim), attn (B, sub_heads, N, N)
        """
        B, N, _ = x.shape
        
        Q = self.q_proj(x)  # (B, N, head_dim)
        K = self.k_proj(x)  # (B, N, head_dim)
        V = self.v_proj(x)  # (B, N, head_dim)
        
        # Reshape for sub-heads: (B, N, hd) → (B, sh, N, sd)
        Q = Q.view(B, N, self.num_sub_heads, self.sub_head_dim).transpose(1, 2)
        K = K.view(B, N, self.num_sub_heads, self.sub_head_dim).transpose(1, 2)
        V = V.view(B, N, self.num_sub_heads, self.sub_head_dim).transpose(1, 2)
        
        # ===== APPLY RoPE to Q and K (BEFORE bilinear scoring) =====
        # This encodes relative position directly into the attention scores
        # No need for sinusoidal PE additive in the embedding layer anymore
        Q, K = self.rope(Q, K)
        
        # Bilinear scoring: Q · A · K^T
        if self.use_low_rank:
            QU = torch.einsum('b h i d, h d r -> b h i r', Q, self.A_U)
            KV = torch.einsum('b h j d, h d r -> b h j r', K, self.A_V)
            scores = torch.einsum('b h i r, b h j r -> b h i j', QU, KV)
        else:
            QA = torch.einsum('b h i d, h d e -> b h i e', Q, self.A)
            scores = torch.einsum('b h i d, b h j d -> b h i j', QA, K)
        
        # Learned temperature
        temperature = self.log_temperature.exp().view(1, self.num_sub_heads, 1, 1)
        scores = scores / temperature
        
        # =========================================================
        # FIX #1: Apply padding mask to attention scores
        # mask shape: (B, 1, 1, N) — broadcast over heads and query dim
        # This prevents padding tokens from receiving/giving attention
        # =========================================================
        if mask is not None:
            scores = scores.masked_fill(mask == 0, float('-inf'))
        
        attn = F.softmax(scores, dim=-1)
        
        # NaN safety: if all keys are masked for a query position (padding row),
        # softmax(-inf, ..., -inf) → nan. Replace with zeros.
        attn = attn.nan_to_num(0.0)
        
        attn = self.dropout(attn)
        
        out = torch.einsum('b h i j, b h j d -> b h i d', attn, V)
        out = out.transpose(1, 2).contiguous().view(B, N, self.head_dim)
        
        return out, attn

# =============================================================================
# SPECTRAL (FFT) FUSION MODULE
# =============================================================================
class SpectralFFTFusion(nn.Module):
    """
    FFT spectral fusion: rfft → learnable filter → irfft → gated residual
    
    FIX #6: Force float32 for FFT operations to prevent NaN under AMP.
    torch.fft.rfft/irfft do not support float16 reliably.
    """
    def __init__(self, embed_dim, max_seq_len=1024, gate_init_bias=-2.0, dropout=0.2):
        super().__init__()
        self.embed_dim = embed_dim
        self.num_freq_bins = max_seq_len // 2 + 1
        
        self.filter_real = nn.Parameter(torch.ones(self.num_freq_bins, embed_dim))
        self.filter_imag = nn.Parameter(torch.zeros(self.num_freq_bins, embed_dim))
        nn.init.normal_(self.filter_imag, std=0.01)
        
        self.pre_norm = nn.LayerNorm(embed_dim)
        
        self.gate_proj = nn.Linear(embed_dim, embed_dim)
        nn.init.zeros_(self.gate_proj.weight)
        nn.init.constant_(self.gate_proj.bias, gate_init_bias)
        
        self.dropout = nn.Dropout(dropout)
    
    def forward(self, x):
        B, N, D = x.shape
        residual = x
        
        x_norm = self.pre_norm(x)
        
        # =====================================================================
        # FIX #6: Force float32 for FFT operations
        # AMP may cast x_norm to float16, but FFT is numerically unstable in fp16
        # =====================================================================
        input_dtype = x_norm.dtype
        x_norm_f32 = x_norm.float()  # Force float32
        
        x_freq = torch.fft.rfft(x_norm_f32, dim=1)
        
        actual_freq_bins = x_freq.shape[1]
        fr = self.filter_real[:actual_freq_bins]
        fi = self.filter_imag[:actual_freq_bins]
        spectral_filter = torch.complex(fr, fi)
        
        x_filtered = x_freq * spectral_filter.unsqueeze(0)
        x_time = torch.fft.irfft(x_filtered, n=N, dim=1)
        
        # Cast back to original dtype (fp16 if under AMP, fp32 otherwise)
        x_time = x_time.to(input_dtype)
        x_time = self.dropout(x_time)
        
        gate = torch.sigmoid(self.gate_proj(residual))
        out = gate * x_time + (1 - gate) * residual
        
        return out

# =============================================================================
# 3-HEAD BILINEAR + FFT + RoPE ATTENTION LAYER
# =============================================================================
class ThreeHeadBilinearFFTRoPEAttention(nn.Module):
    """
    Complete attention layer: 3 bilinear heads (with RoPE) → concat → FFT fusion
    
    Changes from ThreeHeadBilinearFFTAttention:
        - BilinearHead → BilinearHeadRoPE (RoPE applied inside each head)
        - No sinusoidal PE needed at model level anymore
        - rope_base and rope_scaling configurable
    """
    def __init__(self, embed_dim, num_bilinear_heads=3, num_sub_heads=2,
                 max_seq_len=1024, dropout=0.2, gate_init_bias=-2.0,
                 rope_base=10000.0, rope_scaling=None):
        super().__init__()
        self.embed_dim = embed_dim
        self.num_bilinear_heads = num_bilinear_heads
        
        # =====================================================================
        # FIX #2: Robust head dimension computation
        # Ensures ALL head_dims are divisible by num_sub_heads
        # =====================================================================
        head_dims = self._compute_head_dims(embed_dim, num_bilinear_heads, num_sub_heads)
        self.head_dims = head_dims
        
        # 3 Bilinear heads WITH RoPE
        self.heads = nn.ModuleList([
            BilinearHeadRoPE(
                input_dim=embed_dim,
                head_dim=hd,
                num_sub_heads=num_sub_heads,
                dropout=dropout,
                use_low_rank=True,
                rank_ratio=0.5,
                rope_base=rope_base,
                rope_scaling=rope_scaling,
                max_seq_len=max_seq_len
            ) for hd in head_dims
        ])
        
        total_head_dim = sum(head_dims)
        self.concat_proj = nn.Linear(total_head_dim, embed_dim)
        
        self.fft_fusion = SpectralFFTFusion(
            embed_dim=embed_dim,
            max_seq_len=max_seq_len,
            gate_init_bias=gate_init_bias,
            dropout=dropout
        )
        
        self.out_proj = nn.Linear(embed_dim, embed_dim)
        self.dropout = nn.Dropout(dropout)
    
    @staticmethod
    def _compute_head_dims(embed_dim, num_heads, num_sub_heads):
        """
        Compute head dimensions that:
        1. Sum to embed_dim
        2. Each is divisible by num_sub_heads
        3. Are as balanced as possible
        
        FIX #2: The original code had edge cases where head_dims[0] after 
        adjustment might not be divisible by num_sub_heads.
        """
        unit = num_sub_heads  # Minimum granularity
        total_units = embed_dim // unit
        
        if total_units < num_heads:
            raise ValueError(
                f"embed_dim={embed_dim} too small for {num_heads} heads "
                f"with {num_sub_heads} sub-heads each (need at least {num_heads * unit})"
            )
        
        base_units = total_units // num_heads
        remainder_units = total_units % num_heads
        
        head_dims = []
        for i in range(num_heads):
            units = base_units + (1 if i < remainder_units else 0)
            head_dims.append(units * unit)
        
        # Handle any leftover dimensions from embed_dim % unit
        leftover = embed_dim - sum(head_dims)
        if leftover > 0:
            # Add leftover to the last head (may break divisibility, but 
            # this only happens if embed_dim % num_sub_heads != 0, which 
            # shouldn't occur with proper config)
            head_dims[-1] += leftover
        
        # Validation
        assert sum(head_dims) == embed_dim, \
            f"Head dims {head_dims} sum to {sum(head_dims)}, expected {embed_dim}"
        for i, hd in enumerate(head_dims):
            assert hd % num_sub_heads == 0, \
                f"head_dims[{i}]={hd} not divisible by num_sub_heads={num_sub_heads}"
        
        return head_dims
    
    def forward(self, x, mask=None):
        """
        FIX #1: Pass mask through to each bilinear head
        """
        head_outputs = []
        attn_maps = {}
        for i, head in enumerate(self.heads):
            h_out, h_attn = head(x, mask=mask)  # FIX #1: pass mask
            head_outputs.append(h_out)
            attn_maps[f'head_{i}'] = h_attn
        
        concat = torch.cat(head_outputs, dim=-1)
        concat = self.concat_proj(concat)
        fused = self.fft_fusion(concat)
        out = self.out_proj(fused)
        out = self.dropout(out)
        
        return out, attn_maps

# =============================================================================
# FULL MODEL: 3-Head Bilinear + FFT + RoPE
# =============================================================================
class VulnerabilityDetectionBilinearFFTRoPE(nn.Module):
    def __init__(self, config):
        super().__init__()
        self.config = config
        
        # Token embedding (NO positional encoding added here — RoPE handles it)
        self.token_embedding = nn.Embedding(
            config.vocab_size, 
            config.embedding_dim,
            padding_idx=config.special_tokens["<pad>"]
        )
        
        # ===== REMOVED: sinusoidal pos_encoding =====
        # RoPE is applied inside each BilinearHeadRoPE to Q and K directly
        # This means position info goes into attention scores, not embeddings
        # Benefit: embeddings are pure content, position is pure geometric
        
        # 3-Head Bilinear + FFT + RoPE attention layers
        self.layers = nn.ModuleList([
            ThreeHeadBilinearFFTRoPEAttention(
                embed_dim=config.embedding_dim,
                num_bilinear_heads=config.num_bilinear_heads,
                num_sub_heads=config.num_attn_sub_heads,
                max_seq_len=config.max_length,
                dropout=config.dropout,
                gate_init_bias=config.fft_gate_init_bias,
                rope_base=config.rope_base,
                rope_scaling=config.rope_scaling
            ) for _ in range(config.num_layers)
        ])
        
        self.layer_norms = nn.ModuleList([
            nn.LayerNorm(config.embedding_dim) for _ in range(config.num_layers)
        ])
        
        self.feedforwards = nn.ModuleList([
            nn.Sequential(
                nn.Linear(config.embedding_dim, config.embedding_dim * 4),
                nn.GELU(),
                nn.Dropout(config.dropout),
                nn.Linear(config.embedding_dim * 4, config.embedding_dim),
                nn.Dropout(config.dropout)
            ) for _ in range(config.num_layers)
        ])
        
        self.ff_norms = nn.ModuleList([
            nn.LayerNorm(config.embedding_dim) for _ in range(config.num_layers)
        ])
        
        # Aux processor
        self.aux_processor = nn.Sequential(
            nn.Linear(len(config.selected_aux_names), config.aux_projection_dim),
            nn.ReLU(),
            nn.Dropout(config.dropout),
            nn.Linear(config.aux_projection_dim, config.aux_projection_dim),
            nn.ReLU()
        )
        
        # Gating mechanism
        combined_dim = config.embedding_dim + config.aux_projection_dim
        self.gate = nn.Sequential(
            nn.Linear(combined_dim, combined_dim),
            nn.Sigmoid()
        )
        
        # Classifier
        self.classifier = nn.Sequential(
            nn.Linear(combined_dim, combined_dim // 2),
            nn.ReLU(),
            nn.Dropout(config.dropout),
            nn.Linear(combined_dim // 2, config.num_classes)
        )
        
        # [CO m2_two_tier_groups] nhan 2 tang (D171, OWASP_TAXONOMY_PLAN (c)). 0 = tat (ban goc, trung bit).
        #   Tang 2: dau fine da nhan (num_classes = so lop fine, sigmoid moi cot). Tang 1: dau nhom OWASP-SC-2025
        #   (sigmoid moi nhom), chung lop an voi classifier.
        #   m2_group_map[c]  = nhom cua lop fine c (-1 = khong nhom).
        #   m2_aux_to_fine[k] = lop fine cua cot aux k (loai anchor); -1 = dong che do HAM (FunctionEntry): khong co lop anchor.
        #   Tao SAU classifier -> tat co thi khong tieu RNG.
        self.two_tier_groups = int(getattr(config, 'm2_two_tier_groups', 0))
        if self.two_tier_groups > 0:
            gm, af = list(config.m2_group_map), list(config.m2_aux_to_fine)
            assert len(gm) == config.num_classes and len(af) == config.num_aux_features
            M = torch.zeros(config.num_classes, self.two_tier_groups)
            for c, g in enumerate(gm):
                if g is not None and int(g) >= 0:
                    M[c, int(g)] = 1.0
            A = torch.zeros(config.num_aux_features, config.num_classes)
            for k, c in enumerate(af):
                if c is not None and int(c) >= 0:
                    A[k, int(c)] = 1.0
            self.register_buffer('group_map', M, persistent=False)
            self.register_buffer('aux_to_fine', A, persistent=False)
            self.group_head = nn.Linear(combined_dim // 2, self.two_tier_groups)
            self.two_tier_out = None      # (fine_all (B,C), group_all (B,G)) cua lan forward gan nhat
        
        self.dropout = nn.Dropout(config.dropout)

    def forward(self, sequences, auxiliary):
        # Token embedding ONLY (no positional encoding added)
        # RoPE handles position inside attention layers
        x = self.token_embedding(sequences)  # (B, L, D)
        x = self.dropout(x)
        
        # =====================================================================
        # FIX #1: Create padding mask and pass to all attention layers
        # Shape: (B, 1, 1, L) for broadcasting in attention (B, H, N_q, N_k)
        # 1 = valid token, 0 = padding token
        # =====================================================================
        pad_mask = (sequences != self.config.special_tokens["<pad>"])  # (B, L)
        attn_mask = pad_mask.unsqueeze(1).unsqueeze(2)  # (B, 1, 1, L)
        
        # Attention layers with RoPE + FFT
        for i in range(len(self.layers)):
            attn_out, _ = self.layers[i](x, mask=attn_mask)  # FIX #1: pass mask
            x = self.layer_norms[i](x + attn_out)
            ff_out = self.feedforwards[i](x)
            x = self.ff_norms[i](x + ff_out)
        
        # Mean pooling with padding mask (reuse pad_mask)
        pad_mask_expanded = pad_mask.unsqueeze(-1).float()  # (B, L, 1)
        x_masked = x * pad_mask_expanded
        text_repr = x_masked.sum(dim=1) / pad_mask_expanded.sum(dim=1).clamp(min=1)
        
        # Aux features
        aux_repr = self.aux_processor(auxiliary)
        
        # Gated fusion
        combined = torch.cat([text_repr, aux_repr], dim=-1)
        gate_values = self.gate(combined)
        gate_text = gate_values[:, :self.config.embedding_dim]
        gate_aux = gate_values[:, self.config.embedding_dim:]
        gated_text = gate_text * text_repr
        gated_aux = gate_aux * aux_repr
        gated_combined = torch.cat([gated_text, gated_aux], dim=-1)
        
        if self.two_tier_groups > 0:
            return self._two_tier_forward(gated_combined, auxiliary)
        logits = self.classifier(gated_combined)
        return logits

    def _two_tier_forward(self, gated_combined, auxiliary):
        """-> diem (B, 1) cung dang ban goc: dong che do analyzer = logit fine CUA LOP ANCHOR; dong che do ham
        (aux khong anh xa toi lop nao) = max logit tren moi lop fine ('co lo hong bat ky'). Logit day du cua 2 tang
        luu o self.two_tier_out cho loss co mat na va danh gia theo lop/nhom."""
        h = self.classifier[:-1](gated_combined)
        fine_all = self.classifier[-1](h)                                    # (B, C)
        group_all = self.group_head(h)                                       # (B, G)
        sel = auxiliary.to(fine_all.dtype) @ self.aux_to_fine.to(fine_all.dtype)   # (B, C) one-hot lop anchor hoac 0
        has = sel.sum(1, keepdim=True) > 0
        own = (fine_all * sel).sum(1, keepdim=True)
        anyv = fine_all.max(1, keepdim=True).values
        self.two_tier_out = (fine_all, group_all)
        return torch.where(has, own, anyv)

# =============================================================================
# TRAINER
# =============================================================================
class Trainer:
    def __init__(self, model, train_loader, val_loader, test_loader, config):
        self.model = model
        self.train_loader = train_loader
        self.val_loader = val_loader
        self.test_loader = test_loader
        self.config = config
        self.logger = config.logger
        self.global_step = 0  # FIX 2.2: track global steps for warmup
        
        # =================================================================
        # FIX v4.5: Only compute class_weights when they will actually be
        # used (i.e. sampler is OFF). When sampler is ON, alpha=None anyway
        # so computing weights just produces confusing log output like
        # "Class weights: [...]" followed by "Alpha: None".
        # =================================================================
        if config.use_weighted_loss and config.class_weights is None and not config.use_weighted_sampler:
            if train_loader is not None:
                all_labels = train_loader.dataset.labels
                config.class_weights = config.compute_class_weights(all_labels).detach()
            else:
                self.logger.warning("train_loader is None, skipping class weight computation")
        elif config.use_weighted_sampler:
            # Log class distribution for diagnostics without computing weights
            # FIX v5_2.2: Guard against train_loader=None (called from evaluate_model)
            if train_loader is not None:
                all_labels = train_loader.dataset.labels
                if not isinstance(all_labels, torch.Tensor):
                    all_labels = torch.tensor(all_labels, dtype=torch.long)
                counts = torch.bincount(all_labels.long(), minlength=config.num_classes).float()
                self.logger.info("Class distribution (WeightedRandomSampler handles balance):")
                for i in range(config.num_classes):
                    pct = 100.0 * counts[i] / counts.sum()
                    self.logger.info(f"  Class {i}: {int(counts[i]):>8,} samples ({pct:.1f}%)")
        
        # =================================================================
        # FIX v4.2: ANTI-DOUBLE-WEIGHTING LOGIC
        # When WeightedRandomSampler is active, data is already class-balanced
        # at the sampling level. Adding alpha weights to the loss function
        # would double-penalize: rare classes get oversampled AND get higher
        # loss weight. This hurts majority class performance significantly.
        #
        # Strategy:
        #   - WeightedRandomSampler ON  → alpha=None (sampler handles balance)
        #   - WeightedRandomSampler OFF → alpha=class_weights (loss handles balance)
        # =================================================================
        if config.loss_type == 'focal':
            if config.use_weighted_sampler:
                # Sampler already balances classes → no alpha needed
                alpha = None
                self.logger.info(f" Using Focal Loss (gamma={config.focal_gamma}, "
                                 f"label_smoothing={config.label_smoothing})")
                self.logger.info(f"  Alpha: None (WeightedRandomSampler handles class balance)")
            else:
                # No sampler → use alpha weights for class balance
                if config.class_weights is not None:
                    alpha = config.class_weights.to(config.device)
                else:
                    alpha = None
                self.logger.info(f" Using Focal Loss (gamma={config.focal_gamma}, "
                                 f"label_smoothing={config.label_smoothing})")
                if alpha is not None:
                    self.logger.info(f"  Alpha weights: {alpha.tolist()}")
                else:
                    self.logger.info(f"  Alpha: None (uniform)")
            
            # FIX v4.1: FocalLoss now supports label_smoothing
            self.criterion = FocalLoss(
                alpha=alpha,
                gamma=config.focal_gamma,
                label_smoothing=config.label_smoothing,
                reduction='mean'
            )
        else:
            # CrossEntropyLoss path
            # FIX v4.2: Same anti-double-weighting logic
            if config.use_weighted_sampler:
                # Sampler balances → no class weights in loss
                self.criterion = nn.CrossEntropyLoss(
                    label_smoothing=config.label_smoothing
                )
                self.logger.info(f" Using CE + label_smoothing={config.label_smoothing}")
                self.logger.info(f"  Weights: None (WeightedRandomSampler handles class balance)")
            elif config.use_weighted_loss and config.class_weights is not None:
                self.criterion = nn.CrossEntropyLoss(
                    weight=config.class_weights.to(config.device),
                    label_smoothing=config.label_smoothing
                )
                self.logger.info(f" Using weighted CE + label_smoothing={config.label_smoothing}")
            else:
                self.criterion = nn.CrossEntropyLoss(
                    label_smoothing=config.label_smoothing
                )
                self.logger.info(f"Using CE + label_smoothing={config.label_smoothing}")
        
        self.optimizer = optim.AdamW(
            model.parameters(),
            lr=config.learning_rate,
            weight_decay=config.weight_decay
        )
        
        # FIX 2.2: Step-based cosine schedule with linear warmup
        # Total optimizer steps = (steps_per_epoch / accum_steps) * num_epochs
        steps_per_epoch = len(train_loader) if train_loader is not None else 1
        optim_steps_per_epoch = max(1, steps_per_epoch // config.accum_steps)
        total_optim_steps = optim_steps_per_epoch * config.num_epochs
        self.warmup_steps = config.warmup_steps
        self.total_optim_steps = total_optim_steps
        
        # Use LambdaLR for proper warmup + cosine decay per step
        def lr_lambda(current_step):
            if current_step < self.warmup_steps:
                # Linear warmup
                return float(current_step) / float(max(1, self.warmup_steps))
            # Cosine decay after warmup
            progress = float(current_step - self.warmup_steps) / float(
                max(1, self.total_optim_steps - self.warmup_steps))
            return max(0.01, 0.5 * (1.0 + math.cos(math.pi * progress)))
        
        self.scheduler = optim.lr_scheduler.LambdaLR(self.optimizer, lr_lambda)
        
        self.use_amp = config.device.type == 'cuda'
        self.scaler = GradScaler('cuda') if self.use_amp else None
        
        self.best_val_loss = float('inf')
        self.best_macro_f1 = 0.0  
        self.best_epoch = 0
        self.nan_count = 0  # FIX 2.7: NaN tracking
        self.history = {
            'train_loss': [], 'train_acc': [],
            'val_loss': [], 'val_acc': [],
            'val_macro_f1': [], 'val_per_class_f1': [],  # FIX 2.4: per-class tracking
            'lr': []
        }
        
        # TensorBoard logging
        self.writer = None
        self._setup_tensorboard()
        
        # Check for checkpoint to resume
        self.start_epoch = 0
        self._check_for_checkpoint()

    def _setup_tensorboard(self):
        """Setup TensorBoard logging if available."""
        if not TENSORBOARD_AVAILABLE:
            self.logger.info("TensorBoard not available, skipping logging")
            return
        
        from torch.utils.tensorboard import SummaryWriter  # Import here to avoid Pylance warning when disabled
        log_dir = f"logs/tensorboard_bilinear_fft_rope_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        os.makedirs(log_dir, exist_ok=True)
        self.writer = SummaryWriter(log_dir=log_dir)
        self.logger.info(f"TensorBoard logging enabled: {log_dir}")

    def _check_for_checkpoint(self):
        """Check if checkpoint exists and load it if requested."""
        if os.path.exists(self.config.model_save_path):
            self.logger.info(f"Found existing checkpoint at {self.config.model_save_path}")
            self.logger.info("Note: Current implementation saves best model only.")
            self.logger.info("For full resume capability, use --resume flag (add to Main.run())")

    def _save_history(self, epoch):
        """Save training history to JSON after each epoch for crash recovery."""
        import json
        history_path = os.path.splitext(self.config.model_save_path)[0] + '_history.json'
        try:
            payload = {
                'epoch': epoch,
                'best_epoch': self.best_epoch,
                'best_macro_f1': self.best_macro_f1,
                'best_val_loss': self.best_val_loss,
                'history': self.history,
            }
            with open(history_path, 'w') as f:
                json.dump(payload, f, indent=2)
        except Exception as e:
            self.logger.warning(f"Could not save history: {e}")

    def _save_epoch_checkpoint(self, epoch, val_loss, val_macro_f1):
        """
        Save a per-epoch checkpoint for MLflow deployment.
        File: <model_save_dir>/epoch_<N>.pt
        Contains full model + optimizer + scheduler + history for reproducibility.
        """
        save_dir = os.path.dirname(self.config.model_save_path)
        epoch_path = os.path.join(save_dir, f"epoch_{epoch:02d}.pt")
        checkpoint = {
            'epoch': epoch,
            'model_state_dict': self.model.state_dict(),
            'optimizer_state_dict': self.optimizer.state_dict(),
            'scheduler_state_dict': self.scheduler.state_dict(),
            'val_loss': val_loss,
            'val_macro_f1': val_macro_f1,
            'history': self.history,
            'config': {
                'vocab_size': self.config.vocab_size,
                'max_len': self.config.max_length,
                'num_classes': self.config.num_classes,
                'num_aux_features': len(self.config.selected_aux_indices),
            },
            'model_config': {
                'embedding_dim': self.config.embedding_dim,
                'num_bilinear_heads': self.config.num_bilinear_heads,
                'num_attn_sub_heads': self.config.num_attn_sub_heads,
                'num_layers': self.config.num_layers,
                'dropout': self.config.dropout,
                'aux_projection_dim': self.config.aux_projection_dim,
                'selected_aux_indices': self.config.selected_aux_indices,
                'selected_aux_names': self.config.selected_aux_names,
                'fft_gate_init_bias': self.config.fft_gate_init_bias,
                'rope_base': self.config.rope_base,
                'rope_scaling': self.config.rope_scaling,
            },
            'training_config': {
                'seed': self.config.seed,
                'batch_size': self.config.batch_size,
                'learning_rate': self.config.learning_rate,
                'num_epochs': self.config.num_epochs,
                'accum_steps': self.config.accum_steps,
                'weight_decay': self.config.weight_decay,
                'warmup_steps': self.config.warmup_steps,
                'max_grad_norm': self.config.max_grad_norm,
                'use_weighted_loss': self.config.use_weighted_loss,
                'label_smoothing': self.config.label_smoothing,
            },
        }
        torch.save(checkpoint, epoch_path)
        self.logger.info(f"  Saved epoch checkpoint: {epoch_path}")

    def train_epoch(self, epoch):
        self.model.train()
        total_loss = 0
        num_batches = 0  # FIX 2.3: count batches properly for averaging
        correct = 0
        total = 0
        
        progress_bar = tqdm(self.train_loader, desc=f"Epoch {epoch+1}/{self.config.num_epochs}")
        self.optimizer.zero_grad()
        
        for step, batch in enumerate(progress_bar):
            sequences = batch['sequences'].to(self.config.device)
            auxiliary = batch['auxiliary'].to(self.config.device)
            labels = batch['labels'].to(self.config.device)
            
            with autocast(device_type=self.config.device.type, enabled=self.use_amp):
                logits = self.model(sequences, auxiliary)
                loss = self.criterion(logits, labels) / self.config.accum_steps
            
            # NaN check
            if torch.isnan(loss) or torch.isinf(loss):
                self.nan_count += 1
                self.logger.warning(
                    f"  NaN/Inf loss at epoch {epoch+1} step {step} "
                    f"(total NaN count: {self.nan_count})"
                )
                self.optimizer.zero_grad()
                if self.nan_count > 10:
                    self.logger.error("Too many NaN losses, stopping training!")
                    raise RuntimeError("Repeated NaN losses detected")
                continue
            
            if self.use_amp:
                self.scaler.scale(loss).backward()
            else:
                loss.backward()
            
            if (step + 1) % self.config.accum_steps == 0:
                if self.use_amp:
                    self.scaler.unscale_(self.optimizer)
                torch.nn.utils.clip_grad_norm_(self.model.parameters(), self.config.max_grad_norm)
                if self.use_amp:
                    self.scaler.step(self.optimizer)
                    self.scaler.update()
                else:
                    self.optimizer.step()
                self.optimizer.zero_grad()
                
                self.scheduler.step()
                self.global_step += 1
            
            # Track unscaled loss for correct logging
            total_loss += loss.item() * self.config.accum_steps
            num_batches += 1
            predictions = torch.argmax(logits, dim=1)
            correct += (predictions == labels).sum().item()
            total += labels.size(0)
            
            current_lr = self.optimizer.param_groups[0]['lr']
            progress_bar.set_postfix({
                'loss': f"{total_loss / num_batches:.3f}",
                'acc': f"{100.0 * correct / total:.1f}%",
                'lr': f"{current_lr:.2e}"
            })
        
        # FIX #8: Handle leftover gradients from incomplete accumulation
        # FIX v5_2.1: Guard against empty train_loader (step would be undefined)
        if num_batches == 0:
            avg_loss = 0.0
            accuracy = 0.0
            return avg_loss, accuracy
        
        if (step + 1) % self.config.accum_steps != 0:
            if self.use_amp:
                self.scaler.unscale_(self.optimizer)
            torch.nn.utils.clip_grad_norm_(self.model.parameters(), self.config.max_grad_norm)
            if self.use_amp:
                self.scaler.step(self.optimizer)
                self.scaler.update()
            else:
                self.optimizer.step()
            self.optimizer.zero_grad()
            self.scheduler.step()
            self.global_step += 1
        
        avg_loss = total_loss / max(1, num_batches)
        accuracy = 100.0 * correct / max(1, total)
        return avg_loss, accuracy

    def validate(self):
        self.model.eval()
        total_loss = 0
        correct = 0
        total = 0
        all_preds = []
        all_labels = []
        
        with torch.no_grad():
            progress_bar = tqdm(self.val_loader, desc="Validating")
            for batch in progress_bar:
                sequences = batch['sequences'].to(self.config.device)
                auxiliary = batch['auxiliary'].to(self.config.device)
                labels = batch['labels'].to(self.config.device)
                
                with autocast(device_type=self.config.device.type, enabled=self.use_amp):
                    logits = self.model(sequences, auxiliary)
                    loss = self.criterion(logits, labels)
                
                total_loss += loss.item()
                predictions = torch.argmax(logits, dim=1)
                correct += (predictions == labels).sum().item()
                total += labels.size(0)
                all_preds.extend(predictions.cpu().numpy())
                all_labels.extend(labels.cpu().numpy())
        
        avg_loss = total_loss / len(self.val_loader)
        accuracy = 100.0 * correct / total
        macro_f1 = f1_score(all_labels, all_preds, average='macro', zero_division=0)
        per_class_f1 = f1_score(all_labels, all_preds, average=None, zero_division=0)
        return avg_loss, accuracy, macro_f1, per_class_f1

    def test(self):
        """Test the model on test set (evaluation mode)."""
        self.model.eval()
        total_loss = 0
        Y_true = []
        Y_pred = []
        
        with torch.no_grad():
            progress_bar = tqdm(self.test_loader, desc="Testing")
            for batch in progress_bar:
                sequences = batch['sequences'].to(self.config.device)
                auxiliary = batch['auxiliary'].to(self.config.device)
                labels = batch['labels'].to(self.config.device)
                
                with autocast(device_type=self.config.device.type, enabled=self.use_amp):
                    logits = self.model(sequences, auxiliary)
                    loss = self.criterion(logits, labels)
                
                total_loss += loss.item()
                predictions = torch.argmax(logits, dim=1)
                Y_true.extend(labels.cpu().numpy())
                Y_pred.extend(predictions.cpu().numpy())
        
        avg_loss = total_loss / len(self.test_loader)
        accuracy = 100.0 * accuracy_score(Y_true, Y_pred)
        return avg_loss, accuracy, np.array(Y_true), np.array(Y_pred)
    
    def evaluate(self, data_loader, loader_name="Evaluation"):
        """Evaluate model on any data loader (train/val/test)."""
        self.model.eval()
        total_loss = 0
        all_preds = []
        all_labels = []
        
        with torch.no_grad():
            progress_bar = tqdm(data_loader, desc=loader_name)
            for batch in progress_bar:
                sequences = batch['sequences'].to(self.config.device)
                auxiliary = batch['auxiliary'].to(self.config.device)
                labels = batch['labels'].to(self.config.device)
                
                with autocast(device_type=self.config.device.type, enabled=self.use_amp):
                    logits = self.model(sequences, auxiliary)
                    loss = self.criterion(logits, labels)
                
                total_loss += loss.item()
                predictions = torch.argmax(logits, dim=1)
                all_labels.extend(labels.cpu().numpy())
                all_preds.extend(predictions.cpu().numpy())
        
        avg_loss = total_loss / len(data_loader)
        accuracy = 100.0 * accuracy_score(all_labels, all_preds)
        macro_f1 = f1_score(all_labels, all_preds, average='macro', zero_division=0)
        
        self.logger.info(f"{loader_name} - Loss: {avg_loss:.4f}, Acc: {accuracy:.2f}%, Macro-F1: {macro_f1:.4f}")
        return avg_loss, accuracy, macro_f1, np.array(all_labels), np.array(all_preds)

    def save_checkpoint(self, epoch, val_loss, val_macro_f1):
        checkpoint = {
            'epoch': epoch,
            'model_state_dict': self.model.state_dict(),
            'optimizer_state_dict': self.optimizer.state_dict(),
            'scheduler_state_dict': self.scheduler.state_dict(),
            'val_loss': val_loss,
            'val_macro_f1': val_macro_f1,
            'config': {
                'vocab_size': self.config.vocab_size,
                'max_len': self.config.max_length,
                'num_classes': self.config.num_classes,
                'num_aux_features': len(self.config.selected_aux_indices),
            },
            'model_config': {
                'embedding_dim': self.config.embedding_dim,
                'num_bilinear_heads': self.config.num_bilinear_heads,
                'num_attn_sub_heads': self.config.num_attn_sub_heads,
                'num_layers': self.config.num_layers,
                'dropout': self.config.dropout,
                'aux_projection_dim': self.config.aux_projection_dim,
                'selected_aux_indices': self.config.selected_aux_indices,
                'selected_aux_names': self.config.selected_aux_names,
                'fft_gate_init_bias': self.config.fft_gate_init_bias,
                'rope_base': self.config.rope_base,
                'rope_scaling': self.config.rope_scaling,
            },
            'training_config': {
                'seed': self.config.seed,
                'batch_size': self.config.batch_size,
                'learning_rate': self.config.learning_rate,
                'num_epochs': self.config.num_epochs,
                'accum_steps': self.config.accum_steps,
                'weight_decay': self.config.weight_decay,
                'warmup_steps': self.config.warmup_steps,
                'max_grad_norm': self.config.max_grad_norm,
                'use_weighted_loss': self.config.use_weighted_loss,
                'label_smoothing': self.config.label_smoothing,
            },
        }
        torch.save(checkpoint, self.config.model_save_path)
        self.logger.info(f" Saved best model (macro-F1: {val_macro_f1:.4f}, val_loss: {val_loss:.4f})")
    
    def load_checkpoint(self, checkpoint_path):
        """Load checkpoint for resuming training."""
        if not os.path.exists(checkpoint_path):
            self.logger.error(f"Checkpoint not found: {checkpoint_path}")
            return False
        
        checkpoint = torch.load(checkpoint_path, map_location=self.config.device, weights_only=False)
        
        self.model.load_state_dict(checkpoint['model_state_dict'])
        self.optimizer.load_state_dict(checkpoint['optimizer_state_dict'])
        self.scheduler.load_state_dict(checkpoint['scheduler_state_dict'])
        
        self.start_epoch = checkpoint['epoch'] + 1
        self.best_val_loss = checkpoint['val_loss']
        self.best_macro_f1 = checkpoint['val_macro_f1']
        
        self.logger.info(f"Loaded checkpoint from epoch {checkpoint['epoch']}")
        self.logger.info(f"Best val_loss: {self.best_val_loss:.4f}, Best macro-F1: {self.best_macro_f1:.4f}")
        return True
    
    def log_to_tensorboard(self, epoch, train_loss, train_acc, val_loss, val_acc, val_macro_f1, lr):
        """Log metrics to TensorBoard if available."""
        if not self.writer:
            return
        
        self.writer.add_scalar('Loss/Train', train_loss, epoch)
        self.writer.add_scalar('Accuracy/Train', train_acc, epoch)
        self.writer.add_scalar('Loss/Validation', val_loss, epoch)
        self.writer.add_scalar('Accuracy/Validation', val_acc, epoch)
        self.writer.add_scalar('Metrics/Macro-F1', val_macro_f1, epoch)
        self.writer.add_scalar('Learning_Rate', lr, epoch)

    def train(self):
        self.logger.info("=" * 80)
        self.logger.info("STARTING TRAINING - 3-HEAD BILINEAR + FFT + RoPE")
        self.logger.info("=" * 80)
        
        patience = 10
        patience_counter = 0
        
        for epoch in range(self.start_epoch, self.config.num_epochs):
            train_loss, train_acc = self.train_epoch(epoch)
            val_loss, val_acc, val_macro_f1, val_per_class_f1 = self.validate()
            
            current_lr = self.optimizer.param_groups[0]['lr']
            self.logger.info(f"Train Loss: {train_loss:.4f}, Acc: {train_acc:.2f}%")
            self.logger.info(f"Val Loss: {val_loss:.4f}, Acc: {val_acc:.2f}%, Macro-F1: {val_macro_f1:.4f}, LR: {current_lr:.2e}")
            
            # FIX 2.4: Log per-class F1 to detect class imbalance issues
            low_classes = [i for i, f in enumerate(val_per_class_f1) if f < 0.3]
            if low_classes:
                self.logger.info(f"  Low F1 classes (<0.3): {low_classes} → {[f'{val_per_class_f1[c]:.3f}' for c in low_classes]}")
            
            self.history['train_loss'].append(train_loss)
            self.history['train_acc'].append(train_acc)
            self.history['val_loss'].append(val_loss)
            self.history['val_acc'].append(val_acc)
            self.history['val_macro_f1'].append(val_macro_f1)
            self.history['val_per_class_f1'].append(val_per_class_f1.tolist())
            self.history['lr'].append(current_lr)
            
            # FIX v5_2.4: Save training history to JSON after each epoch
            self._save_history(epoch)
            
            # FIX v5_2.5: Save per-epoch .pt checkpoint for MLflow
            self._save_epoch_checkpoint(epoch, val_loss, val_macro_f1)
            
            # Log to TensorBoard
            self.log_to_tensorboard(epoch, train_loss, train_acc, val_loss, val_acc, val_macro_f1, current_lr)
            
            # FIX 2.2: Scheduler is now stepped per optimizer step (inside train_epoch)
            # No epoch-level scheduler.step() needed
            
            if val_macro_f1 > self.best_macro_f1:
                self.best_macro_f1 = val_macro_f1
                self.best_val_loss = val_loss
                self.best_epoch = epoch
                self.save_checkpoint(epoch, val_loss, val_macro_f1)
                patience_counter = 0
            else:
                patience_counter += 1
            
            if patience_counter >= patience:
                self.logger.info(f"\nEarly stopping at epoch {epoch+1}")
                break
            
            self.logger.info("")
        
        # =====================================================================
        # FIX #3: Add map_location for safe checkpoint loading
        # =====================================================================
        self.logger.info(f"\nLoading best model from epoch {self.best_epoch}")
        checkpoint = torch.load(
            self.config.model_save_path, 
            map_location=self.config.device,  # FIX #3
            weights_only=False
        )
        self.model.load_state_dict(checkpoint['model_state_dict'])
        
        test_loss, test_acc, Y_true, Y_pred = self.test()
        self.logger.info(f"Test Loss: {test_loss:.4f}, Acc: {test_acc:.2f}%")
        
        self.logger.info("\n" + "=" * 80)
        self.logger.info("DETAILED TEST METRICS")
        self.logger.info("=" * 80)
        precision = precision_score(Y_true, Y_pred, average='macro', zero_division=0)
        recall = recall_score(Y_true, Y_pred, average='macro', zero_division=0)
        f1 = f1_score(Y_true, Y_pred, average='macro', zero_division=0)
        self.logger.info(f"Macro Precision: {precision:.4f}")
        self.logger.info(f"Macro Recall: {recall:.4f}")
        self.logger.info(f"Macro F1-Score: {f1:.4f}")
        
        # Log to TensorBoard
        if self.writer:
            self.writer.add_scalar('Test/Loss', test_loss, self.global_step)
            self.writer.add_scalar('Test/Accuracy', test_acc, self.global_step)
            self.writer.add_scalar('Test/Macro-Precision', precision, self.global_step)
            self.writer.add_scalar('Test/Macro-Recall', recall, self.global_step)
            self.writer.add_scalar('Test/Macro-F1', f1, self.global_step)
            self.writer.close()
            self.logger.info("TensorBoard logs saved")
        
        # Log per-class test metrics
        per_class_f1 = f1_score(Y_true, Y_pred, average=None, zero_division=0)
        per_class_precision = precision_score(Y_true, Y_pred, average=None, zero_division=0)
        per_class_recall = recall_score(Y_true, Y_pred, average=None, zero_division=0)
        self.logger.info("\nPer-class test metrics:")
        for i in range(self.config.num_classes):
            self.logger.info(
                f"  Class {i:2d}: P={per_class_precision[i]:.3f}  "
                f"R={per_class_recall[i]:.3f}  F1={per_class_f1[i]:.3f}"
            )
        
        return self.history, test_loss, test_acc, Y_true, Y_pred

# =============================================================================
# VISUALIZATION
# =============================================================================
class ResultVisualizer:
    def __init__(self, history, test_loss, test_acc, Y_true, Y_pred, num_classes, logger):
        self.history = history
        self.test_loss = test_loss
        self.test_acc = test_acc
        self.Y_true = Y_true
        self.Y_pred = Y_pred
        self.num_classes = num_classes
        self.logger = logger
        os.makedirs("outputs/plots_bilinear_fft_rope", exist_ok=True)

    def plot_training_curves(self):
        fig, axes = plt.subplots(1, 3, figsize=(20, 5))
        
        # Loss
        axes[0].plot(self.history['train_loss'], label='Train Loss')
        axes[0].plot(self.history['val_loss'], label='Val Loss')
        axes[0].set_xlabel('Epoch')
        axes[0].set_ylabel('Loss')
        axes[0].set_title('Loss (3-Head FFT + RoPE)')
        axes[0].legend()
        axes[0].grid(True)
        
        # Accuracy
        axes[1].plot(self.history['train_acc'], label='Train Acc')
        axes[1].plot(self.history['val_acc'], label='Val Acc')
        axes[1].set_xlabel('Epoch')
        axes[1].set_ylabel('Accuracy (%)')
        axes[1].set_title('Accuracy (3-Head FFT + RoPE)')
        axes[1].legend()
        axes[1].grid(True)
        
        # Macro F1 — NEW subplot
        axes[2].plot(self.history['val_macro_f1'], label='Val Macro-F1', color='green')
        axes[2].set_xlabel('Epoch')
        axes[2].set_ylabel('Macro F1')
        axes[2].set_title('Validation Macro F1')
        axes[2].legend()
        axes[2].grid(True)
        
        plt.tight_layout()
        plt.savefig('outputs/plots_bilinear_fft_rope/training_curves.png', dpi=300, bbox_inches='tight')
        plt.close()
        self.logger.info(" Saved training curves")

    def plot_confusion_matrix(self):
        cm = confusion_matrix(self.Y_true, self.Y_pred, labels=range(self.num_classes))
        plt.figure(figsize=(12, 10))
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues')
        plt.xlabel('Predicted')
        plt.ylabel('True')
        plt.title(f'Confusion Matrix (Test Acc: {self.test_acc:.2f}%)')
        plt.savefig('outputs/plots_bilinear_fft_rope/confusion_matrix.png', dpi=300, bbox_inches='tight')
        plt.close()
        self.logger.info(" Saved confusion matrix")

    def plot_per_class_metrics(self):
        precision = precision_score(self.Y_true, self.Y_pred, average=None, zero_division=0)
        recall = recall_score(self.Y_true, self.Y_pred, average=None, zero_division=0)
        f1 = f1_score(self.Y_true, self.Y_pred, average=None, zero_division=0)
        x = np.arange(self.num_classes)
        width = 0.25
        fig, ax = plt.subplots(figsize=(14, 6))
        ax.bar(x - width, precision, width, label='Precision')
        ax.bar(x, recall, width, label='Recall')
        ax.bar(x + width, f1, width, label='F1-Score')
        ax.set_xlabel('Class')
        ax.set_ylabel('Score')
        ax.set_title('Per-Class Metrics (3-Head FFT + RoPE)')
        ax.set_xticks(x)
        ax.legend()
        ax.grid(True, axis='y')
        plt.tight_layout()
        plt.savefig('outputs/plots_bilinear_fft_rope/per_class_metrics.png', dpi=300, bbox_inches='tight')
        plt.close()
        self.logger.info(" Saved per-class metrics")

# =============================================================================
# MAIN
# =============================================================================
class Main:
    def __init__(self):
        self.config = Config()

    def load_data(self):
        try:
            data_path = self.config.data_path
            if not os.path.exists(data_path):
                self.config.logger.error(f"Data file not found: {data_path}")
                return None, None, None
            
            data = torch.load(data_path, weights_only=False)
            if '_provenance' not in data:
                self.config.logger.warning(
                    f"  {data_path} khong co '_provenance' - day KHONG phai file da qua "
                    f"dedup_and_group_split.py, split co the con leakage (near-dup / cung file).")
            else:
                self.config.logger.info(f"  Split method: {data['_provenance'].get('method')}")

            if 'train_sequences' in data:
                self.config.logger.info("Loading pre-split data format")
                train_sequences = data['train_sequences']
                train_auxiliary = data['train_auxiliary']
                train_labels = data['train_labels']
                val_sequences = data['val_sequences']
                val_auxiliary = data['val_auxiliary']
                val_labels = data['val_labels']
                test_sequences = data['test_sequences']
                test_auxiliary = data['test_auxiliary']
                test_labels = data['test_labels']
            elif 'sequences' in data and 'train_idx' in data:
                self.config.logger.info("Loading indices-based data format")
                sequences = data['sequences']
                auxiliary = data['auxiliary']
                labels = data['labels']
                train_idx = data['train_idx']
                val_idx = data['val_idx']
                test_idx = data['test_idx']
                train_sequences = sequences[train_idx]
                train_auxiliary = auxiliary[train_idx]
                train_labels = labels[train_idx]
                val_sequences = sequences[val_idx]
                val_auxiliary = auxiliary[val_idx]
                val_labels = labels[val_idx]
                test_sequences = sequences[test_idx]
                test_auxiliary = auxiliary[test_idx]
                test_labels = labels[test_idx]
            else:
                self.config.logger.error("Unknown data format!")
                return None, None, None
            
            actual_num_aux = train_auxiliary.shape[1]
            self.config.logger.info(f"Detected {actual_num_aux} auxiliary features from data")
            
            # FIX v5_2.3: Only warn if metadata explicitly set a different value
            if self.config.num_aux_features is not None and self.config.num_aux_features != actual_num_aux:
                self.config.logger.warning(
                    f"  Config has {self.config.num_aux_features} aux features, "
                    f"but data has {actual_num_aux}. Using data value."
                )
            self.config.num_aux_features = actual_num_aux
            
            if len(self.config.selected_aux_indices) > actual_num_aux:
                self.config.logger.warning(
                    f"  Auto-adjusting selected_aux_indices from "
                    f"{len(self.config.selected_aux_indices)} to {actual_num_aux}"
                )
                self.config.selected_aux_indices = list(range(min(10, actual_num_aux)))
            
            selected_indices = self.config.selected_aux_indices
            
            train_dataset = VulnDataset(train_sequences, train_auxiliary, train_labels, selected_indices)
            val_dataset = VulnDataset(val_sequences, val_auxiliary, val_labels, selected_indices)
            test_dataset = VulnDataset(test_sequences, test_auxiliary, test_labels, selected_indices)
            
            # =================================================================
            # FIX v5.2: WeightedRandomSampler with configurable weighting
            #
            # v4 used 1/count (inverse) which is too aggressive:
            #   Class 2 (182K) gets weight ~0.000005 → effectively starved
            #   Class 5 (6.8K) gets weight ~0.000147 → 27x oversampled
            #   Result: Class 2 F1=0.054 (!) — model can't learn majority class
            #
            # v5 default: 1/√count (sqrt) — gentle rebalancing:
            #   Class 2: √(1/182K) ≈ 0.0023  vs Class 5: √(1/6.8K) ≈ 0.012
            #   Ratio = 5.2x (vs 26.7x with inverse) — much more balanced
            #   Majority classes still appear frequently enough to learn patterns
            #
            # Modes: 'sqrt' (recommended), 'inverse' (aggressive), 'log' (very gentle)
            # =================================================================
            sampler = None
            if self.config.use_weighted_sampler:
                train_labels_tensor = train_dataset.labels
                class_counts = torch.bincount(train_labels_tensor, minlength=self.config.num_classes).float()
                class_counts = class_counts.clamp(min=1)
                
                mode = self.config.sampler_weight_mode
                if mode == 'sqrt':
                    class_sample_weights = 1.0 / torch.sqrt(class_counts)
                elif mode == 'log':
                    class_sample_weights = 1.0 / torch.log1p(class_counts)
                else:  # 'inverse' (v4 behavior)
                    class_sample_weights = 1.0 / class_counts
                
                # Normalize so weights sum to num_classes (interpretable as relative frequency)
                class_sample_weights = class_sample_weights / class_sample_weights.sum() * self.config.num_classes
                
                # Assign weight to each sample based on its class
                sample_weights = class_sample_weights[train_labels_tensor]
                sampler = WeightedRandomSampler(
                    weights=sample_weights,
                    num_samples=len(sample_weights),
                    replacement=True
                )
                
                # Logging with correct effective_samples computation
                total_weight = sample_weights.sum().item()
                self.config.logger.info(f" WeightedRandomSampler enabled (mode='{mode}'):")
                self.config.logger.info(f"  Total training samples per epoch: {len(sample_weights):,}")
                self.config.logger.info(f"  Class rebalancing effect:")
                for i in range(self.config.num_classes):
                    count = int(class_counts[i])
                    w = class_sample_weights[i].item()
                    # Expected samples/epoch = count * weight * (total_samples / total_weight)
                    expected = count * w / total_weight * len(sample_weights)
                    original_pct = count / len(sample_weights) * 100
                    rebalanced_pct = expected / len(sample_weights) * 100
                    self.config.logger.info(
                        f"    Class {i:2d}: {count:>8,} ({original_pct:5.1f}%) "
                        f"→ ~{expected:>8,.0f} ({rebalanced_pct:5.1f}%) "
                        f"[{rebalanced_pct/original_pct:.1f}x]"
                    )
            
            # Create DataLoaders
            # Note: sampler and shuffle are mutually exclusive
            train_loader = DataLoader(
                train_dataset, batch_size=self.config.batch_size,
                shuffle=(sampler is None),  # Only shuffle if no sampler
                sampler=sampler,            # WeightedRandomSampler if enabled
                num_workers=self.config.num_workers, pin_memory=self.config.pin_memory,
                persistent_workers=False
            )
            val_loader = DataLoader(
                val_dataset, batch_size=self.config.batch_size, shuffle=False,
                num_workers=self.config.num_workers, pin_memory=self.config.pin_memory,
                persistent_workers=False
            )
            test_loader = DataLoader(
                test_dataset, batch_size=self.config.batch_size, shuffle=False,
                num_workers=self.config.num_workers, pin_memory=self.config.pin_memory,
                persistent_workers=False
            )
            
            # =================================================================
            # FIX 3.3: Load loss_configs.json from preprocessing if available
            # This uses the class weights pre-computed by pre_data7_enhanced.py
            # which are more carefully calculated than the simple runtime formula.
            # =================================================================
            self._load_loss_configs()
            
            self.config.logger.info(f" Data loaded successfully")
            self.config.logger.info(f"  Train: {len(train_dataset)} | Val: {len(val_dataset)} | Test: {len(test_dataset)}")
            
            return train_loader, val_loader, test_loader
        except Exception as e:
            self.config.logger.error(f"Failed to load data: {e}")
            import traceback
            traceback.print_exc()
            return None, None, None
    
    def _load_loss_configs(self):
        """
        FIX 3.3: Load pre-computed loss configurations from preprocessing.
        Looks for loss_configs.json in the same directory as processed_data.pt.
        
        FIX v4.4: When WeightedRandomSampler is active, class_weights are loaded
        for LOGGING ONLY — they will NOT be used as Focal Loss alpha (the Trainer
        anti-double-weighting logic in FIX v4.2 sets alpha=None when sampler is on).
        This prevents the load-order dependency where _load_loss_configs() could
        set class_weights BEFORE Trainer reads them.
        """
        import json
        
        # Auto-detect path: same directory as data_path
        if self.config.loss_configs_path is None:
            data_dir = os.path.dirname(self.config.data_path)
            candidate = os.path.join(data_dir, 'loss_configs.json')
            if os.path.exists(candidate):
                self.config.loss_configs_path = candidate
        
        if self.config.loss_configs_path and os.path.exists(self.config.loss_configs_path):
            try:
                with open(self.config.loss_configs_path, 'r') as f:
                    loss_configs = json.load(f)
                
                self.config.logger.info(f" Loaded loss_configs.json from preprocessing:")
                self.config.logger.info(f"  Path: {self.config.loss_configs_path}")
                
                # Extract imbalance info
                dataset_info = loss_configs.get('dataset_info', {})
                imbalance_ratio = dataset_info.get('imbalance_ratio', 0)
                self.config.logger.info(f"  Imbalance ratio: {imbalance_ratio:.2f}:1")
                
                # Load class-balanced weights (beta=0.9999, Cui et al., 2019)
                class_weights_dict = loss_configs.get('class_weights', {})
                cb_weights = class_weights_dict.get('class_balanced_beta_0.9999', None)
                
                if cb_weights is not None:
                    if self.config.use_weighted_sampler:
                        # FIX v4.4: Log but don't apply — sampler handles balance
                        self.config.logger.info(f"  Class-balanced weights from preprocessing (INFO ONLY):")
                        self.config.logger.info(f"  Weights: {[f'{w:.4f}' for w in cb_weights]}")
                        self.config.logger.info(f"  NOTE: NOT used for loss alpha (WeightedRandomSampler is active)")
                    else:
                        # No sampler → use these weights for loss alpha
                        self.config.class_weights = torch.tensor(cb_weights, dtype=torch.float32)
                        self.config.logger.info(f"  Using class-balanced weights (beta=0.9999) from preprocessing:")
                        self.config.logger.info(f"  Weights: {[f'{w:.4f}' for w in cb_weights]}")
                else:
                    self.config.logger.info(f"  No class-balanced weights found, will compute at runtime")
                    
            except Exception as e:
                self.config.logger.warning(f"  Could not load loss_configs.json: {e}")
                self.config.logger.warning(f"  Will compute class weights at runtime")
        else:
            self.config.logger.info(f"  loss_configs.json not found, will compute class weights at runtime")

    def run(self):
        self.config.logger.info("=" * 80)
        self.config.logger.info("3-HEAD BILINEAR + FFT FUSION + RoPE")
        self.config.logger.info("VULNERABILITY DETECTION MODEL")
        self.config.logger.info("=" * 80)
        self.config.logger.info("All 3 improvements from survey analysis:")
        self.config.logger.info("  1. Separate K projection: Q·A·Q^T → Q·A·K^T (Section 3.1)")
        self.config.logger.info("  2. RoPE positional encoding: sinusoidal → rotary (Section 7.3)")
        self.config.logger.info("  3. Low-rank bilinear: A → U·V^T (Section 3.2)")
        self.config.logger.info("Plus existing improvements:")
        self.config.logger.info("  4. 3 specialized bilinear heads")
        self.config.logger.info("  5. FFT spectral fusion (Section 11 + 3.4)")
        self.config.logger.info("  6. Learned per-head temperature (Section 1.7)")
        self.config.logger.info("  7. Gated residual for FFT stability")
        self.config.logger.info("Applied fixes in this version:")
        self.config.logger.info("  FIX #1: Padding mask passed to all attention layers")
        self.config.logger.info("  FIX #2: Robust head dim computation (always divisible)")
        self.config.logger.info("  FIX #3: map_location in torch.load for portability")
        self.config.logger.info("  FIX #5: RoPE cache device optimization")
        self.config.logger.info("  FIX #6: FFT forced float32 under AMP (prevents NaN)")
        self.config.logger.info("  FIX #7: Bounded class weights (capped at 10x)")
        self.config.logger.info("  FIX #8: Leftover gradient accumulation flush")
        self.config.logger.info("  FIX #9: Removed CUDA_LAUNCH_BLOCKING for speed")
        self.config.logger.info("V4 fixes:")
        self.config.logger.info("  FIX v4.1: FocalLoss uses F.cross_entropy + label_smoothing")
        self.config.logger.info("  FIX v4.2: Anti-double-weighting (sampler ON → alpha=None)")
        self.config.logger.info("  FIX v4.3: Trainer null-guard for evaluate_model()")
        self.config.logger.info("  FIX v4.4: _load_loss_configs respects sampler state")
        self.config.logger.info("  FIX v4.5: Skip class_weights compute when sampler ON (clean logs)")
        self.config.logger.info("  FIX v4.6: AdaptiveFocalLoss updated with F.cross_entropy + smoothing")
        self.config.logger.info("V5 fixes (based on v4 epoch 1-2 analysis):")
        self.config.logger.info("  FIX v5.1: label_smoothing 0.1→0.05 (less confidence penalty)")
        self.config.logger.info("  FIX v5.2: Sampler 1/count→1/√count (gentle rebalancing)")
        self.config.logger.info("  FIX v5.3: Single imbalance strategy (no double-handling)")
        if self.config.use_weighted_sampler and self.config.loss_type == 'cross_entropy':
            self.config.logger.info("    Strategy: OPTION A — Sampler + CE (recommended)")
        elif not self.config.use_weighted_sampler and self.config.loss_type == 'focal':
            self.config.logger.info("    Strategy: OPTION B — Focal + alpha (research)")
        else:
            self.config.logger.info(f"    Strategy: CUSTOM — sampler={self.config.use_weighted_sampler}, loss={self.config.loss_type}")
        self.config.logger.info("Training fixes applied:")
        self.config.logger.info(f"  - Seed: {self.config.seed} (deterministic)")
        self.config.logger.info(f"  - Step-based warmup: {self.config.warmup_steps} steps")
        self.config.logger.info(f"  - Label smoothing: {self.config.label_smoothing}")
        self.config.logger.info(f"  - DataLoader: workers={self.config.num_workers}, pin_memory={self.config.pin_memory}")
        self.config.logger.info(f"  - NaN detection: enabled")
        self.config.logger.info("Class imbalance handling:")
        self.config.logger.info(f"  - WeightedRandomSampler: {self.config.use_weighted_sampler} (mode={self.config.sampler_weight_mode})")
        self.config.logger.info(f"  - Loss: {self.config.loss_type} (gamma={self.config.focal_gamma})")
        self.config.logger.info(f"  - Loss configs from preprocessing: auto-detect")
        self.config.logger.info("")
        
        train_loader, val_loader, test_loader = self.load_data()
        if train_loader is None:
            return
        
        self.config.logger.info("\nCreating model...")
        model = VulnerabilityDetectionBilinearFFTRoPE(self.config).to(self.config.device)
        
        total_params = sum(p.numel() for p in model.parameters())
        trainable_params = sum(p.numel() for p in model.parameters() if p.requires_grad)
        self.config.logger.info(f"Model created:")
        self.config.logger.info(f"  Total parameters: {total_params:,}")
        self.config.logger.info(f"  Trainable parameters: {trainable_params:,}")
        self.config.logger.info(f"  Model size: {total_params * 4 / 1024**2:.2f} MB")
        
        attn_params = sum(p.numel() for name, p in model.named_parameters() 
                         if 'layers' in name and 'feedforward' not in name and 'norm' not in name)
        rope_params = sum(p.numel() for name, p in model.named_parameters() if 'rope' in name)
        fft_params = sum(p.numel() for name, p in model.named_parameters() if 'fft' in name)
        self.config.logger.info(f"  Attention params: {attn_params:,}")
        self.config.logger.info(f"  RoPE params (buffers): {rope_params:,}")
        self.config.logger.info(f"  FFT fusion params: {fft_params:,}")
        
        if hasattr(model.layers[0], 'head_dims'):
            self.config.logger.info(f"  Head dims: {model.layers[0].head_dims}")
        
        trainer = Trainer(model, train_loader, val_loader, test_loader, self.config)
        
        # Check for checkpoint to resume (optional - uncomment to enable)
        # resume_checkpoint = "path/to/checkpoint.pt"
        # if os.path.exists(resume_checkpoint):
        #     trainer.load_checkpoint(resume_checkpoint)
        #     self.config.logger.info(f"Resuming from checkpoint: {resume_checkpoint}")
        
        history, test_loss, test_acc, Y_true, Y_pred = trainer.train()
        
        if history:
            self.config.logger.info("\nGenerating visualizations...")
            visualizer = ResultVisualizer(
                history, test_loss, test_acc, Y_true, Y_pred, 
                self.config.num_classes, self.config.logger
            )
            visualizer.plot_training_curves()
            visualizer.plot_confusion_matrix()
            visualizer.plot_per_class_metrics()
        
        self.config.logger.info("\n" + "=" * 80)
        self.config.logger.info(" TRAINING COMPLETED")
        self.config.logger.info("=" * 80)
    
    def evaluate_model(self, checkpoint_path, data_loader, loader_name="Evaluation"):
        """Evaluate a saved model checkpoint on any data loader."""
        self.config.logger.info(f"Loading model from checkpoint: {checkpoint_path}")
        
        if not os.path.exists(checkpoint_path):
            self.config.logger.error(f"Checkpoint not found: {checkpoint_path}")
            return None
        
        # Load model
        model = VulnerabilityDetectionBilinearFFTRoPE(self.config).to(self.config.device)
        checkpoint = torch.load(checkpoint_path, map_location=self.config.device, weights_only=False)
        model.load_state_dict(checkpoint['model_state_dict'])
        
        # Create trainer without training
        trainer = Trainer(model, None, None, data_loader, self.config)
        
        # Evaluate
        self.config.logger.info(f"\nEvaluating on {loader_name} set...")
        avg_loss, accuracy, macro_f1, Y_true, Y_pred = trainer.evaluate(data_loader, loader_name)
        
        return avg_loss, accuracy, macro_f1, Y_true, Y_pred

if __name__ == "__main__":
    main = Main()
    main.run()