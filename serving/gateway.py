"""
PQC Inter-Bank Gateway với ML Vulnerability Scanner
================================================================================
Flow:
  POST /deploy-contract  → [ML scan Solidity] → [PQC sign] → [Besu deploy]
  POST /transfer         → [ML scan calldata] → [PQC sign] → [Besu transfer]
  GET  /health           → status check
  GET  /scan             → scan only (không gửi lên Besu)

MLflow model: vulnerability_detection_best (VulnLSTM, 12 classes)
"""

import os
import re
import json
import time
import logging
import asyncio
import hashlib
import subprocess
from typing import Optional, Dict, Any, List
from datetime import datetime
from functools import lru_cache

import torch
import numpy as np
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
import mlflow
import mlflow.pytorch
import httpx
import uvicorn

from model_architecture import VulnLSTM, ModelConfig

# ============================================================================
# CONFIG
# ============================================================================

MLFLOW_URI        = os.getenv("MLFLOW_URI",        "http://127.0.0.1:5000")
MLFLOW_MODEL_NAME = os.getenv("MLFLOW_MODEL_NAME", "vulnerability_detection_best")
MLFLOW_MODEL_STAGE= os.getenv("MLFLOW_MODEL_STAGE","Production")   # hoặc "latest"

BESU_RPC_URL      = os.getenv("BESU_RPC_URL",      "http://127.0.0.1:8545")
BESU_CHAIN_ID     = int(os.getenv("BESU_CHAIN_ID", "1337"))

# Contract addresses (từ deployment của bạn)
CONTRACT_TRANSFER = os.getenv("CONTRACT_TRANSFER",  "0x153F4430d43e29C20d9DAE0241371fB73D4075a3")
CONTRACT_AUDIT    = os.getenv("CONTRACT_AUDIT",     "0x79bC297BB93663b5a5978b66Be0239727A77f77d")

# ML thresholds
ML_BLOCK_THRESHOLD  = float(os.getenv("ML_BLOCK_THRESHOLD",  "0.85"))  # confidence để BLOCK
ML_WARN_THRESHOLD   = float(os.getenv("ML_WARN_THRESHOLD",   "0.60"))  # confidence để WARN

# Model inference config (phải khớp với training)
MAX_LENGTH       = int(os.getenv("MAX_LENGTH",    "1024"))
NUM_CLASSES      = int(os.getenv("NUM_CLASSES",   "12"))
NUM_AUX_FEATURES = int(os.getenv("NUM_AUX_FEATURES", "13"))
PAD_IDX          = 0

# ============================================================================
# LOGGING
# ============================================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger("pqc_gateway")

# ============================================================================
# VULNERABILITY CLASSES (12 lớp — khớp với training)
# ============================================================================

CLASS_NAMES = [
    "NonVulnerable",
    "Reentrancy",
    "IntegerOverflow",
    "DenialOfService",
    "CallToUnknown",
    "WeakAccessControl",
    "UnusedReturn",
    "TransactionOrderDependence",
    "Timestamp",
    "MishandledException",
    "GasException",
    "ExternalBug",
]

# Classes mà gateway sẽ BLOCK (không forward lên Besu)
CRITICAL_CLASSES = {
    1,  # Reentrancy
    2,  # IntegerOverflow
    5,  # WeakAccessControl
    3,  # DenialOfService
}

# ============================================================================
# SOLIDITY TOKENIZER (simple rule-based, khớp với preprocessing)
# ============================================================================

SOLIDITY_KEYWORDS = [
    "pragma", "solidity", "contract", "interface", "library",
    "function", "modifier", "event", "emit", "constructor",
    "fallback", "receive", "public", "private", "internal", "external",
    "view", "pure", "payable", "virtual", "override",
    "returns", "return", "if", "else", "for", "while", "do",
    "require", "revert", "assert", "try", "catch",
    "mapping", "struct", "enum", "address", "bool", "string",
    "uint", "uint8", "uint16", "uint32", "uint64", "uint128", "uint256",
    "int", "int8", "int256", "bytes", "bytes32",
    "import", "is", "new", "delete", "memory", "storage", "calldata",
    "msg", "block", "tx", "this", "super",
    "transfer", "send", "call", "delegatecall", "staticcall",
    "keccak256", "sha256", "ecrecover", "abi",
    "true", "false", "null",
]

SPECIAL_TOKENS = {"<pad>": 0, "<unk>": 1, "<sos>": 2, "<eos>": 3, "<mask>": 4}


class SolidityTokenizer:
    """
    Rule-based tokenizer cho Solidity code.
    Vocabulary được build từ keywords + character-level fallback.
    
    Trong production, bạn nên load vocab từ metadata.pt của training.
    """

    def __init__(self, vocab_size: int = 10000):
        self.vocab_size = vocab_size
        self.token2idx: Dict[str, int] = dict(SPECIAL_TOKENS)
        self._build_base_vocab()

    def _build_base_vocab(self):
        """Build vocab từ Solidity keywords."""
        idx = len(SPECIAL_TOKENS)
        for kw in SOLIDITY_KEYWORDS:
            if kw not in self.token2idx:
                self.token2idx[kw] = idx
                idx += 1

    def load_vocab_from_metadata(self, metadata_path: str):
        """
        Load vocab từ processed_metadata.pt (nếu có).
        Gọi hàm này khi khởi động gateway nếu bạn có metadata file.
        """
        try:
            meta = torch.load(metadata_path, map_location="cpu", weights_only=False)
            if isinstance(meta, dict):
                cfg = meta.get("config", meta)
                vocab = cfg.get("vocab", cfg.get("token2idx", None))
                if vocab:
                    self.token2idx = vocab
                    logger.info(f"✅ Loaded vocab from metadata: {len(vocab)} tokens")
                    return True
        except Exception as e:
            logger.warning(f"⚠️  Could not load vocab from {metadata_path}: {e}")
        return False

    def tokenize(self, code: str) -> List[str]:
        """Tokenize Solidity code thành list of tokens."""
        # Xóa comments
        code = re.sub(r"//[^\n]*", " ", code)
        code = re.sub(r"/\*.*?\*/", " ", code, flags=re.DOTALL)
        # Tách operators
        code = re.sub(r"([{}()\[\];,.])", r" \1 ", code)
        code = re.sub(r"([+\-*/%=<>!&|^~])", r" \1 ", code)
        tokens = code.split()
        return tokens

    def encode(self, code: str, max_length: int = MAX_LENGTH) -> torch.Tensor:
        """Encode Solidity code → token indices tensor (1, max_length)."""
        tokens = self.tokenize(code)
        tokens = ["<sos>"] + tokens[:max_length - 2] + ["<eos>"]

        indices = []
        for t in tokens:
            idx = self.token2idx.get(t, SPECIAL_TOKENS["<unk>"])
            indices.append(idx)

        # Pad đến max_length
        if len(indices) < max_length:
            indices += [PAD_IDX] * (max_length - len(indices))
        else:
            indices = indices[:max_length]

        return torch.tensor(indices, dtype=torch.long).unsqueeze(0)  # (1, max_length)


# ============================================================================
# AUXILIARY FEATURES EXTRACTOR
# ============================================================================

class AuxFeaturesExtractor:
    """
    Trích xuất 13 auxiliary features từ Solidity code.
    Thứ tự phải khớp với training:
      0:  sequence_length
      1:  sliced_code_length
      2:  struct_num_tokens
      3:  struct_num_functions
      4:  struct_num_modifiers
      5:  struct_num_events
      6:  struct_has_constructor
      7:  struct_has_fallback
      8:  graph_total_functions
      9:  graph_avg_calls_per_function
      10: graph_has_cycles
      11: graph_max_propagation_depth
      12: graph_cyclomatic_complexity
    """

    def extract(self, code: str, tokens: List[str]) -> torch.Tensor:
        features = [
            self._sequence_length(tokens),
            self._sliced_code_length(code),
            self._num_tokens(tokens),
            self._num_functions(code),
            self._num_modifiers(code),
            self._num_events(code),
            self._has_constructor(code),
            self._has_fallback(code),
            self._total_functions(code),
            self._avg_calls_per_function(code),
            self._has_cycles(code),
            self._max_propagation_depth(code),
            self._cyclomatic_complexity(code),
        ]
        return torch.tensor(features, dtype=torch.float32).unsqueeze(0)  # (1, 13)

    def _sequence_length(self, tokens):
        return float(min(len(tokens), MAX_LENGTH))

    def _sliced_code_length(self, code):
        return float(len(code))

    def _num_tokens(self, tokens):
        return float(len(tokens))

    def _num_functions(self, code):
        return float(len(re.findall(r'\bfunction\b', code)))

    def _num_modifiers(self, code):
        return float(len(re.findall(r'\bmodifier\b', code)))

    def _num_events(self, code):
        return float(len(re.findall(r'\bevent\b', code)))

    def _has_constructor(self, code):
        return 1.0 if re.search(r'\bconstructor\b', code) else 0.0

    def _has_fallback(self, code):
        return 1.0 if re.search(r'\b(fallback|receive)\b', code) else 0.0

    def _total_functions(self, code):
        return float(len(re.findall(r'\bfunction\b', code)))

    def _avg_calls_per_function(self, code):
        n_funcs = len(re.findall(r'\bfunction\b', code))
        n_calls = len(re.findall(r'\.(call|transfer|send|delegatecall)\b', code))
        return float(n_calls / n_funcs) if n_funcs > 0 else 0.0

    def _has_cycles(self, code):
        """Phát hiện loop patterns (proxy cho cycles trong call graph)."""
        has_loop = bool(re.search(r'\b(for|while|do)\b', code))
        has_recursive = self._detect_recursive(code)
        return 1.0 if (has_loop or has_recursive) else 0.0

    def _detect_recursive(self, code):
        """Phát hiện recursive calls đơn giản."""
        funcs = re.findall(r'function\s+(\w+)', code)
        for func in funcs:
            pattern = rf'function\s+{func}[^}}]*{func}\s*\('
            if re.search(pattern, code, re.DOTALL):
                return True
        return False

    def _max_propagation_depth(self, code):
        """Ước tính độ sâu call chain."""
        depth = 0
        current = 0
        for char in code:
            if char == '{':
                current += 1
                depth = max(depth, current)
            elif char == '}':
                current = max(0, current - 1)
        return float(min(depth, 20))  # cap at 20

    def _cyclomatic_complexity(self, code):
        """Tính cyclomatic complexity: M = E - N + 2P."""
        branches = len(re.findall(
            r'\b(if|else|for|while|do|case|catch|&&|\|\|)\b', code
        ))
        return float(branches + 1)  # simplified: decisions + 1


# ============================================================================
# ML SCANNER
# ============================================================================

class MLScanner:
    """
    Load VulnLSTM từ MLflow và scan Solidity code.
    Cache inference theo bytecode hash để giảm latency.
    """

    def __init__(self):
        self.model: Optional[VulnLSTM] = None
        self.tokenizer = SolidityTokenizer()
        self.aux_extractor = AuxFeaturesExtractor()
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self._cache: Dict[str, Dict] = {}  # hash → scan result
        self.loaded = False
        self.load_time: Optional[str] = None

    def load_model(self):
        """Load model từ checkpoint .pt file trực tiếp."""
        checkpoint_path = os.getenv(
            "MODEL_CHECKPOINT",
            os.path.join(os.path.dirname(__file__), "fold0_epoch14_f10.9661.pt")
        )
        logger.info(f"🔄 Loading model từ checkpoint: {checkpoint_path}")

        if not os.path.exists(checkpoint_path):
            raise FileNotFoundError(f"Checkpoint không tìm thấy: {checkpoint_path}")

        # Load checkpoint
        try:
            checkpoint = torch.load(checkpoint_path, map_location=self.device, weights_only=True)
        except Exception:
            checkpoint = torch.load(checkpoint_path, map_location=self.device, weights_only=False)

        # Wrap nếu là raw state_dict
        if not isinstance(checkpoint, dict) or "model_state_dict" not in checkpoint:
            checkpoint = {"model_state_dict": checkpoint}

        # Đọc model_config từ checkpoint nếu có
        if "model_config" in checkpoint:
            model_config = ModelConfig(**checkpoint["model_config"])
        else:
            model_config = ModelConfig()

        # Đọc config từ state_dict
        state_dict = checkpoint["model_state_dict"]
        vocab_size  = state_dict["embedding.token_embedding.weight"].shape[0]
        max_length  = state_dict["embedding.position_embedding.weight"].shape[0]
        num_classes = state_dict["classifier.8.weight"].shape[0]
        num_aux     = state_dict["aux_projection.0.weight"].shape[1]

        logger.info(f"   vocab_size={vocab_size}, max_length={max_length}, "
                    f"num_classes={num_classes}, num_aux={num_aux}")

        # Tạo config object tối giản
        class _Cfg:
            pass
        cfg = _Cfg()
        cfg.vocab_size           = vocab_size
        cfg.max_length           = max_length
        cfg.num_classes          = num_classes
        cfg.num_aux_features     = num_aux
        cfg.selected_aux_indices = list(range(num_aux))
        cfg.special_tokens       = {"<pad>": 0, "<unk>": 1, "<sos>": 2, "<eos>": 3, "<mask>": 4}

        # Build và load model
        self.model = VulnLSTM(cfg, model_config).to(self.device)

        # Strip DataParallel prefix nếu có
        if any(k.startswith("module.") for k in state_dict):
            state_dict = {k[7:]: v for k, v in state_dict.items()}

        missing, unexpected = self.model.load_state_dict(state_dict, strict=False)
        if missing:
            logger.warning(f"⚠️  Missing keys: {missing[:3]}")
        if unexpected:
            logger.warning(f"⚠️  Unexpected keys: {unexpected[:3]}")

        self.model.eval()
        self.loaded = True
        self.load_time = datetime.now().isoformat()
        logger.info(f"✅ Model loaded on {self.device} — "
                    f"{sum(p.numel() for p in self.model.parameters()):,} parameters")

    def scan(self, solidity_code: str) -> Dict[str, Any]:
        """
        Scan Solidity code và trả về vulnerability report.
        
        Returns:
            {
              "verdict": "PASS" | "WARN" | "BLOCK",
              "class": "NonVulnerable" | ...,
              "class_idx": int,
              "confidence": float,
              "probabilities": {class_name: float, ...},
              "cached": bool,
              "inference_ms": float,
            }
        """
        if not self.loaded or self.model is None:
            raise RuntimeError("ML model chưa được load. Gọi load_model() trước.")

        # Cache lookup theo hash của code
        code_hash = hashlib.sha256(solidity_code.encode()).hexdigest()[:16]
        if code_hash in self._cache:
            result = dict(self._cache[code_hash])
            result["cached"] = True
            return result

        t0 = time.perf_counter()

        # 1. Tokenize
        tokens = self.tokenizer.tokenize(solidity_code)
        input_ids = self.tokenizer.encode(solidity_code, MAX_LENGTH).to(self.device)

        # 2. Auxiliary features
        aux = self.aux_extractor.extract(solidity_code, tokens).to(self.device)

        # 3. Attention mask
        attention_mask = (input_ids != PAD_IDX).long()

        # 4. Inference
        with torch.no_grad():
            logits = self.model(input_ids, aux, attention_mask)
            probs  = torch.softmax(logits, dim=-1).squeeze(0).cpu().numpy()

        inference_ms = (time.perf_counter() - t0) * 1000

        pred_idx    = int(probs.argmax())
        confidence  = float(probs[pred_idx])
        class_name  = CLASS_NAMES[pred_idx] if pred_idx < len(CLASS_NAMES) else str(pred_idx)

        # 5. Verdict
        if pred_idx != 0 and confidence >= ML_BLOCK_THRESHOLD:
            verdict = "BLOCK"
        elif pred_idx != 0 and confidence >= ML_WARN_THRESHOLD:
            verdict = "WARN"
        else:
            verdict = "PASS"

        # Extra: BLOCK ngay nếu là critical class dù confidence thấp hơn
        if pred_idx in CRITICAL_CLASSES and confidence >= ML_WARN_THRESHOLD:
            verdict = "BLOCK"

        result = {
            "verdict":       verdict,
            "class":         class_name,
            "class_idx":     pred_idx,
            "confidence":    round(confidence, 4),
            "probabilities": {
                CLASS_NAMES[i]: round(float(p), 4)
                for i, p in enumerate(probs)
            },
            "cached":        False,
            "inference_ms":  round(inference_ms, 2),
        }

        # Cache result
        self._cache[code_hash] = dict(result)
        return result


# ============================================================================
# PQC SIGNER — gọi pqc-besu JAR (Dilithium3 / CRYSTALS)
# ============================================================================

class PQCSigner:
    """
    Wrapper gọi pqc-besu-1.0-SNAPSHOT.jar để ký transaction bằng Dilithium3.
    JAR nhận arguments: fromBank toBank amount currency
    JAR in JSON ra stdout.
    """

    DEFAULT_JAR = os.path.join(
        os.path.expanduser("~"),
        "pqc-besu", "target", "pqc-besu-1.0-SNAPSHOT.jar"
    )

    def __init__(self):
        self.jar_path  = os.getenv("PQC_JAR_PATH", self.DEFAULT_JAR)
        self.algorithm = "CRYSTALS-Dilithium3"
        self._jar_ok   = os.path.exists(self.jar_path)
        if not self._jar_ok:
            logger.warning(f"⚠️  PQC JAR không tìm thấy: {self.jar_path}")

    def sign_transaction(self, tx_data: Dict) -> Dict:
        """
        Gọi JAR để tạo key pair mới và ký transaction bằng Dilithium3.
        Trả về tx_data được bổ sung: pqcSignature (Dilithium3), pqcPublicKey, payloadHash (SHA-256).
        """
        tx_type   = tx_data.get("type", "tx")
        from_bank = tx_data.get("sender",         "GATEWAY")
        to_bank   = tx_data.get("recipient_bank",
                    tx_data.get("receiver",        "BESU"))
        amount    = str(tx_data.get("amount",      "0"))
        currency  = "VND"

        # Deploy: dùng solidity_code_hash làm "amount" để JAR sign đúng payload
        if tx_type == "deploy":
            amount = tx_data.get("solidity_code_hash", "0")[:20]  # rút gọn

        if self._jar_ok:
            try:
                result = subprocess.run(
                    ["java", "-jar", self.jar_path,
                     from_bank, to_bank, amount, currency],
                    capture_output=True, text=True, timeout=30
                )
                stdout = result.stdout.strip()
                json_start = stdout.find("{")
                if json_start == -1:
                    raise ValueError("Không tìm thấy JSON trong stdout JAR")
                pqc_result = json.loads(stdout[json_start:])

                tx_data["pqc_signature"]  = pqc_result.get("pqcSignature", "")
                tx_data["pqc_public_key"] = pqc_result.get("pqcPublicKey", "")
                tx_data["payload_hash"]   = pqc_result.get("payloadHash", "")
                tx_data["pqc_algorithm"]  = pqc_result.get("algorithm", self.algorithm)
                tx_data["signed_at"]      = datetime.now().isoformat()
                sig_len = len(tx_data["pqc_signature"])
                logger.info(f"✅ PQC Dilithium3 signed: sig_b64_len={sig_len} chars (~{sig_len*3//4} bytes)")
                return tx_data

            except subprocess.TimeoutExpired:
                logger.error("❌ PQC JAR timeout (>30s)")
            except Exception as e:
                logger.error(f"❌ PQC JAR error: {e}")

        # Fallback stub nếu JAR lỗi
        logger.warning("⚠️  PQC signing fallback to STUB")
        tx_data["pqc_signature"] = f"STUB:{hashlib.sha256(json.dumps(tx_data, sort_keys=True).encode()).hexdigest()}"
        tx_data["pqc_algorithm"] = self.algorithm
        tx_data["signed_at"]     = datetime.now().isoformat()
        return tx_data


# ============================================================================
# BESU CLIENT
# ============================================================================

class BesuClient:
    """JSON-RPC client cho Hyperledger Besu."""

    def __init__(self):
        self.rpc_url  = BESU_RPC_URL
        self.chain_id = BESU_CHAIN_ID

    async def eth_call(self, method: str, params: list) -> Any:
        payload = {
            "jsonrpc": "2.0",
            "method":  method,
            "params":  params,
            "id":      1,
        }
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(self.rpc_url, json=payload)
            resp.raise_for_status()
            data = resp.json()
            if "error" in data:
                raise HTTPException(status_code=502, detail=f"Besu RPC error: {data['error']}")
            return data.get("result")

    async def send_raw_transaction(self, signed_tx: str) -> str:
        return await self.eth_call("eth_sendRawTransaction", [signed_tx])

    async def get_tx_receipt(self, tx_hash: str) -> Dict:
        return await self.eth_call("eth_getTransactionReceipt", [tx_hash])

    async def health_check(self) -> bool:
        try:
            result = await self.eth_call("eth_blockNumber", [])
            return result is not None
        except Exception:
            return False


# ============================================================================
# PYDANTIC SCHEMAS
# ============================================================================

class DeployContractRequest(BaseModel):
    solidity_code: str = Field(..., description="Solidity source code của contract")
    sender:        str = Field(..., description="Địa chỉ ví người deploy (0x...)")
    constructor_args: Optional[List] = Field(default=[], description="Constructor arguments")
    force:         bool = Field(default=False, description="Bypass WARN (không bypass BLOCK)")

class TransferRequest(BaseModel):
    solidity_code:    Optional[str] = Field(default=None, description="Source code để scan (optional)")
    sender:           str  = Field(..., description="Địa chỉ ví người gửi")
    recipient_bank:   str  = Field(..., description="Địa chỉ ngân hàng nhận")
    amount:           int  = Field(..., description="Số tiền (wei)")
    transfer_id:      str  = Field(..., description="Mã giao dịch")
    force:            bool = Field(default=False, description="Bypass WARN")

class ScanOnlyRequest(BaseModel):
    solidity_code: str = Field(..., description="Solidity source code cần scan")


# ============================================================================
# APP SETUP
# ============================================================================

app = FastAPI(
    title="PQC Inter-Bank Gateway",
    description="ML vulnerability scanning + PQC signing + Hyperledger Besu",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global instances
scanner = MLScanner()
signer  = PQCSigner()
besu    = BesuClient()


@app.on_event("startup")
async def startup():
    """Load ML model khi gateway khởi động."""
    logger.info("🚀 PQC Gateway starting up...")
    try:
        scanner.load_model()
        logger.info("✅ ML Scanner ready")
    except Exception as e:
        logger.error(f"❌ Failed to load ML model: {e}")
        logger.warning("⚠️  Gateway sẽ chạy nhưng ML scan bị disabled")


# ============================================================================
# ENDPOINTS
# ============================================================================

@app.get("/health")
async def health():
    """Health check endpoint."""
    besu_ok = await besu.health_check()
    return {
        "status":        "ok",
        "ml_scanner":    "ready" if scanner.loaded else "not_loaded",
        "ml_model":      MLFLOW_MODEL_NAME,
        "ml_device":     str(scanner.device),
        "besu_rpc":      "connected" if besu_ok else "unreachable",
        "besu_url":      BESU_RPC_URL,
        "chain_id":      BESU_CHAIN_ID,
        "timestamp":     datetime.now().isoformat(),
    }


@app.post("/scan")
async def scan_only(req: ScanOnlyRequest):
    """
    Chỉ scan code, không gửi lên Besu.
    Dùng để test hoặc pre-check trước khi deploy.
    """
    if not scanner.loaded:
        raise HTTPException(status_code=503, detail="ML scanner chưa sẵn sàng")

    scan_result = scanner.scan(req.solidity_code)
    return {
        "scan":       scan_result,
        "thresholds": {
            "block": ML_BLOCK_THRESHOLD,
            "warn":  ML_WARN_THRESHOLD,
        },
    }


@app.post("/deploy-contract")
async def deploy_contract(req: DeployContractRequest):
    """
    Flow:
      1. ML scan Solidity code
      2. Nếu BLOCK → từ chối
      3. Nếu WARN và force=False → từ chối với warning
      4. PQC sign
      5. Gửi lên Besu
    """
    request_id = f"deploy_{int(time.time()*1000)}"
    logger.info(f"[{request_id}] Deploy request từ {req.sender}")

    # ── STEP 1: ML SCAN ──────────────────────────────────────────────────────
    scan_result = None
    if scanner.loaded:
        try:
            scan_result = scanner.scan(req.solidity_code)
            logger.info(
                f"[{request_id}] ML scan: {scan_result['verdict']} "
                f"({scan_result['class']} {scan_result['confidence']:.2%}) "
                f"in {scan_result['inference_ms']:.1f}ms"
            )
        except Exception as e:
            logger.error(f"[{request_id}] ML scan error: {e}")
            scan_result = {"verdict": "SKIP", "error": str(e)}

    # ── STEP 2: VERDICT CHECK ─────────────────────────────────────────────────
    if scan_result and scan_result.get("verdict") == "BLOCK":
        return {
            "status":     "BLOCKED",
            "request_id": request_id,
            "reason":     f"Vulnerability detected: {scan_result['class']} (confidence {scan_result['confidence']:.2%})",
            "scan":       scan_result,
            "action":     "Contract deploy rejected by ML security scanner",
        }

    if scan_result and scan_result.get("verdict") == "WARN" and not req.force:
        return {
            "status":     "WARNING",
            "request_id": request_id,
            "reason":     f"Potential vulnerability: {scan_result['class']} (confidence {scan_result['confidence']:.2%})",
            "scan":       scan_result,
            "action":     "Resubmit với force=true để bypass warning",
        }

    # ── STEP 3: PQC SIGN ─────────────────────────────────────────────────────
    tx_data = {
        "type":             "deploy",
        "sender":           req.sender,
        "solidity_code_hash": hashlib.sha256(req.solidity_code.encode()).hexdigest(),
        "constructor_args": req.constructor_args,
        "chain_id":         BESU_CHAIN_ID,
        "timestamp":        datetime.now().isoformat(),
        "request_id":       request_id,
    }
    signed_tx = signer.sign_transaction(tx_data)

    # ── STEP 4: GỬI LÊN BESU ─────────────────────────────────────────────────
    # TODO: Thay bằng actual signed transaction bytes
    # tx_hash = await besu.send_raw_transaction(signed_tx["raw_tx"])
    tx_hash = f"0x{hashlib.sha256(json.dumps(signed_tx, sort_keys=True).encode()).hexdigest()}"

    logger.info(f"[{request_id}] Deploy submitted: {tx_hash}")

    return {
        "status":     "SUBMITTED",
        "request_id": request_id,
        "tx_hash":    tx_hash,
        "scan":       scan_result,
        "signed_tx":  signed_tx,
    }


@app.post("/transfer")
async def transfer(req: TransferRequest):
    """
    Flow:
      1. ML scan (Solidity code nếu có, hoặc generate minimal code từ calldata)
      2. Nếu BLOCK → từ chối
      3. PQC sign calldata
      4. Gửi lên Besu
    """
    request_id = f"transfer_{int(time.time()*1000)}"
    logger.info(f"[{request_id}] Transfer {req.amount} wei từ {req.sender} → {req.recipient_bank}")

    # ── STEP 1: ML SCAN ──────────────────────────────────────────────────────
    scan_result = None
    if scanner.loaded and req.solidity_code:
        try:
            scan_result = scanner.scan(req.solidity_code)
            logger.info(
                f"[{request_id}] ML scan: {scan_result['verdict']} "
                f"({scan_result['class']} {scan_result['confidence']:.2%})"
            )
        except Exception as e:
            logger.error(f"[{request_id}] ML scan error: {e}")
            scan_result = {"verdict": "SKIP", "error": str(e)}
    elif scanner.loaded and not req.solidity_code:
        # Scan calldata representation nếu không có source code
        calldata_code = f"""
        // Auto-generated from calldata
        contract TransferProxy {{
            function transfer(address recipient, uint256 amount) external payable {{
                // transfer_id: {req.transfer_id}
                payable(recipient).transfer(amount);
            }}
        }}
        """
        try:
            scan_result = scanner.scan(calldata_code)
        except Exception:
            scan_result = None

    # ── STEP 2: VERDICT CHECK ─────────────────────────────────────────────────
    if scan_result and scan_result.get("verdict") == "BLOCK":
        return {
            "status":     "BLOCKED",
            "request_id": request_id,
            "reason":     f"Vulnerability detected: {scan_result['class']} (confidence {scan_result['confidence']:.2%})",
            "scan":       scan_result,
        }

    if scan_result and scan_result.get("verdict") == "WARN" and not req.force:
        return {
            "status":     "WARNING",
            "request_id": request_id,
            "reason":     f"Potential vulnerability: {scan_result['class']} (confidence {scan_result['confidence']:.2%})",
            "scan":       scan_result,
            "action":     "Resubmit với force=true để bypass warning",
        }

    # ── STEP 3: PQC SIGN ─────────────────────────────────────────────────────
    tx_data = {
        "type":           "transfer",
        "sender":         req.sender,
        "recipient_bank": req.recipient_bank,
        "amount":         req.amount,
        "transfer_id":    req.transfer_id,
        "contract":       CONTRACT_TRANSFER,
        "chain_id":       BESU_CHAIN_ID,
        "timestamp":      datetime.now().isoformat(),
        "request_id":     request_id,
    }
    signed_tx = signer.sign_transaction(tx_data)

    # ── STEP 4: GỬI LÊN BESU ─────────────────────────────────────────────────
    # TODO: Thay bằng actual web3 call
    tx_hash = f"0x{hashlib.sha256(json.dumps(signed_tx, sort_keys=True).encode()).hexdigest()}"

    logger.info(f"[{request_id}] Transfer submitted: {tx_hash}")

    return {
        "status":     "SUBMITTED",
        "request_id": request_id,
        "tx_hash":    tx_hash,
        "scan":       scan_result,
        "transfer": {
            "sender":         req.sender,
            "recipient_bank": req.recipient_bank,
            "amount":         req.amount,
            "transfer_id":    req.transfer_id,
        },
    }


# ============================================================================
# MAIN
# ============================================================================

if __name__ == "__main__":
    uvicorn.run(
        "gateway:app",
        host="0.0.0.0",
        port=8080,
        reload=False,
        log_level="info",
    )
