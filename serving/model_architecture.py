"""
Model Architecture for Vulnerability Detection
================================================================================
File này chứa ONLY kiến trúc model, không có training logic.
Được import bởi cả training script và evaluation/deploy script.

Usage:
    from model_architecture import VulnLSTM, ModelConfig, TokenEmbedding

QUAN TRỌNG:
    Forward pass trong file này phải luôn khớp với
    FinalLSTM_Vulnerability_Enhanced_FIXED.py — bao gồm
    pack_padded_sequence và attention_mask truncation.
"""

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.nn.utils.rnn import pack_padded_sequence, pad_packed_sequence
from dataclasses import dataclass
from typing import Dict


# ============================================================================
# MODEL CONFIGURATION
# ============================================================================

@dataclass
class ModelConfig:
    """Model architecture configuration"""
    num_layers: int = 2
    bidirectional: bool = True
    hidden_dim: int = 256
    pooling_strategy: str = "attention"

    use_tokens: bool = True
    use_aux: bool = True

    embedding_dim: int = 256
    dropout: float = 0.3
    aux_projection_dim: int = 64

    def get_name(self) -> str:
        bi = "Bi" if self.bidirectional else "Uni"
        features = []
        if self.use_tokens:
            features.append("T")
        if self.use_aux:
            features.append("A")
        return f"{bi}LSTM{self.num_layers}L_H{self.hidden_dim}_{self.pooling_strategy}_{''.join(features)}"


# ============================================================================
# POOLING MODULES
# ============================================================================

class LastHiddenPooling(nn.Module):
    def forward(self, hidden_states, attention_mask):
        lengths = attention_mask.sum(dim=1).clamp(min=1) - 1
        return hidden_states[torch.arange(hidden_states.size(0)), lengths]


class MeanPooling(nn.Module):
    def forward(self, hidden_states, attention_mask):
        mask = attention_mask.unsqueeze(-1).float()
        return (hidden_states * mask).sum(dim=1) / mask.sum(dim=1).clamp(min=1)


class MaxPooling(nn.Module):
    def forward(self, hidden_states, attention_mask):
        mask = attention_mask.unsqueeze(-1).expand_as(hidden_states)
        masked = hidden_states.clone()
        masked[mask == 0] = -1e4
        return masked.max(dim=1)[0]


class AttentionPooling(nn.Module):
    def __init__(self, hidden_dim):
        super().__init__()
        self.attn = nn.Sequential(
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.Tanh(),
            nn.Linear(hidden_dim // 2, 1),
        )

    def forward(self, hidden_states, attention_mask):
        scores = self.attn(hidden_states).squeeze(-1)
        scores = scores.masked_fill(attention_mask == 0, -1e4)
        weights = F.softmax(scores, dim=1).unsqueeze(-1)
        return (hidden_states * weights).sum(dim=1)


def get_pooling_layer(strategy: str, hidden_dim: int) -> nn.Module:
    mapping = {
        "last":      LastHiddenPooling,
        "mean":      MeanPooling,
        "max":       MaxPooling,
        "attention": lambda: AttentionPooling(hidden_dim),
    }
    if strategy not in mapping:
        raise ValueError(f"Unknown pooling: {strategy}. Options: {list(mapping.keys())}")
    cls = mapping[strategy]
    return cls() if strategy != "attention" else cls()


# ============================================================================
# TOKEN EMBEDDING
# ============================================================================

class TokenEmbedding(nn.Module):
    def __init__(self, vocab_size: int, embed_dim: int, max_len: int = 1024, padding_idx: int = 0):
        super().__init__()
        self.token_embedding    = nn.Embedding(vocab_size, embed_dim, padding_idx=padding_idx)
        self.position_embedding = nn.Embedding(max_len, embed_dim)
        self.layer_norm         = nn.LayerNorm(embed_dim)
        self.dropout            = nn.Dropout(0.1)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        positions = torch.arange(x.size(1), device=x.device).unsqueeze(0)
        emb = self.token_embedding(x) + self.position_embedding(positions)
        return self.dropout(self.layer_norm(emb))


# ============================================================================
# MAIN MODEL
# ============================================================================

class VulnLSTM(nn.Module):
    """
    LSTM model for vulnerability detection.

    Forward pass dùng pack_padded_sequence để LSTM bỏ qua padding,
    khớp hoàn toàn với FinalLSTM_Vulnerability_Enhanced_FIXED.py.

    Args:
        config: Object có các thuộc tính:
            - vocab_size          : int
            - max_length          : int
            - num_classes         : int
            - selected_aux_indices: List[int]  (ưu tiên)  hoặc
              num_aux_features    : int         (fallback)
            - special_tokens      : Dict[str, int]
        model_config: ModelConfig instance
    """

    def __init__(self, config, model_config: ModelConfig):
        super().__init__()
        self.mc = model_config

        # ── Token branch ────────────────────────────────────────────────────
        if self.mc.use_tokens:
            self.embedding = TokenEmbedding(
                vocab_size   = config.vocab_size,
                embed_dim    = model_config.embedding_dim,
                max_len      = config.max_length,
                padding_idx  = config.special_tokens["<pad>"],
            )
            self.lstm = nn.LSTM(
                input_size   = model_config.embedding_dim,
                hidden_size  = model_config.hidden_dim,
                num_layers   = model_config.num_layers,
                batch_first  = True,
                bidirectional= model_config.bidirectional,
                dropout      = model_config.dropout if model_config.num_layers > 1 else 0,
            )
            lstm_out_dim = model_config.hidden_dim * (2 if model_config.bidirectional else 1)
            self.pooling = get_pooling_layer(model_config.pooling_strategy, lstm_out_dim)
        else:
            lstm_out_dim = 0

        # ── Auxiliary branch ────────────────────────────────────────────────
        if self.mc.use_aux:
            # Ưu tiên selected_aux_indices (khớp với training Config)
            if hasattr(config, "selected_aux_indices"):
                n_aux = len(config.selected_aux_indices)
            else:
                n_aux = config.num_aux_features

            self.aux_projection = nn.Sequential(
                nn.Linear(n_aux, model_config.aux_projection_dim),
                nn.LayerNorm(model_config.aux_projection_dim),
                nn.ReLU(),
                nn.Dropout(model_config.dropout),
            )
            aux_dim = model_config.aux_projection_dim
        else:
            aux_dim = 0

        # ── Classifier ──────────────────────────────────────────────────────
        combined_dim = lstm_out_dim + aux_dim
        if combined_dim == 0:
            raise ValueError("At least one of use_tokens or use_aux must be True")

        self.classifier = nn.Sequential(
            nn.Linear(combined_dim, 512),
            nn.LayerNorm(512),
            nn.ReLU(),
            nn.Dropout(model_config.dropout),
            nn.Linear(512, 256),
            nn.LayerNorm(256),
            nn.ReLU(),
            nn.Dropout(model_config.dropout),
            nn.Linear(256, config.num_classes),
        )

        self._init_weights()

    # ── Weight initialisation (khớp với training file) ──────────────────────
    def _init_weights(self):
        for name, param in self.named_parameters():
            if "weight" in name and param.dim() > 1:
                nn.init.xavier_uniform_(param)
            elif "bias" in name:
                nn.init.zeros_(param)

    # ── Forward pass (khớp hoàn toàn với training file) ─────────────────────
    def forward(
        self,
        input_ids:      torch.Tensor,   # (B, L)  long
        auxiliary:      torch.Tensor,   # (B, n_aux)  float
        attention_mask: torch.Tensor,   # (B, L)  long  — 1=real, 0=pad
    ) -> torch.Tensor:                  # (B, num_classes)
        parts = []

        if self.mc.use_tokens:
            embedded = self.embedding(input_ids)                        # (B, L, E)

            # ✅ pack_padded_sequence — LSTM bỏ qua padding token
            lengths = attention_mask.sum(dim=1).cpu().clamp(min=1)      # (B,)
            packed  = pack_padded_sequence(
                embedded, lengths, batch_first=True, enforce_sorted=False
            )
            packed_out, _ = self.lstm(packed)
            hidden_states, _ = pad_packed_sequence(packed_out, batch_first=True)  # (B, L', H)

            # ✅ Truncate attention_mask nếu pad_packed_sequence trả về
            #    sequence ngắn hơn max_length (xảy ra khi batch không có
            #    sequence nào dài tối đa)
            if hidden_states.size(1) != attention_mask.size(1):
                attention_mask = attention_mask[:, :hidden_states.size(1)]

            parts.append(self.pooling(hidden_states, attention_mask))   # (B, H)

        if self.mc.use_aux:
            parts.append(self.aux_projection(auxiliary))                # (B, aux_dim)

        combined = torch.cat(parts, dim=1)                              # (B, combined_dim)
        return self.classifier(combined)                                # (B, num_classes)