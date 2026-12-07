"""
Wrapper: tai tao corpus kieu "952.126 mau" (khong loc category, giong pipeline
goc) nhung dung bo trich 21 dac trung phu tro moi (13 goc + 3 CEI + 5 CFG/DFG),
va tokenization KHONG canonical hoa dinh danh (vocab mo, ~100k, giong ban goc).

Danh nhan: THEO TEN THU MUC (primary_label, dung phuong phap luan GOC cua
luan van/paper - KHONG dung pattern-based labeling thu nghiem). Chi fix bug
mat marker (do category-filter them sau nay gay ra), khong doi cach gan nhan.

Nguon: /home/deployer/Desktop/projectAI/SourceCodesCleaned1/ (111.897 file .sol,
day du 12 lop, ban CHINH THUC/day du cua BCCC-SCsVul-2024 - da xac nhan qua
dem file tung lop, khong con thu muc *_original_backup hay "copy" trung lap
nhu cac ban SourceCodesCleaned cu).

2026-11-10: MAC DINH doi sang vocab_v8_canonical.json + BAT canonical hoa dinh
danh (VAR_N/FUNC_N) - vocab v8 sinh tu chinh hang so cua tokenizer.py nen
khop 100% voi cach tach token cua pipeline (vocab v7 duoc build bang regex
KHAC: ~12.700 token kieu "msg.sender" khong bao gio duoc pipeline sinh ra).
Truyen --legacy-v7 de tai tao dung cau hinh cu (vocab v7, khong canonical).

Chay: python3 run_952k_21features.py [--base-dir ...] [--output-dir ...] [--legacy-v7]
(thuong duoc goi qua run_full_pipeline.sh)
"""
import argparse
import shutil
import sys
sys.path.insert(0, '.')
from main_anchor_COMPLETE import PipelineConfig, IntegratedVulnerabilityTokenizer

HERE = "/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset"
BASE_DIR = "/home/deployer/Desktop/projectAI/SourceCodesCleaned1"
OUTPUT_DIR = f"{HERE}/outpt_952k_21feat"
# (shared vocab goc - KHONG bi ghi de, run vocab - ban sao rieng cho lan chay nay)
VOCAB_V8 = (f"{HERE}/vocab_v8_canonical.json", f"{HERE}/vocab_v8_952k_run.json")
VOCAB_V7 = ("/home/deployer/Desktop/projectAI/buildVocab/vocab_v7_final.json",
            "/home/deployer/Desktop/projectAI/buildVocab/vocab_v7_952k_run.json")


def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-dir", default=BASE_DIR)
    ap.add_argument("--output-dir", default=OUTPUT_DIR)
    ap.add_argument("--shared-vocab", default=None,
                    help="Vocab goc (mac dinh: v8 canonical, hoac v7 neu --legacy-v7)")
    ap.add_argument("--run-vocab", default=None,
                    help="Ban sao vocab cho lan chay nay (pre_data7 PHAI dung file nay)")
    ap.add_argument("--legacy-v7", action="store_true",
                    help="Tai tao cau hinh cu: vocab v7 + KHONG canonical hoa dinh danh")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--labels-csv", default=None,
                    help="BCCC-SCsVul-2024.csv: nhan day du cua moi ID (can khi --base-dir chi la 1 mau)")
    ap.add_argument("--no-merge-ids", action="store_true",
                    help="KHONG gop ban sao cung ID giua cac thu muc lop (hanh vi cu)")
    return ap.parse_args()


# 2026-09-08: BAT BUOC boc trong if __name__ == "__main__" - pipeline dung
# multiprocessing (spawn) cho semantic analysis; neu code o top-level (khong
# co guard nay), moi worker con spawn ra se RE-IMPORT file nay nhu mot
# module, tuc la CHAY LAI TU DAU toan bo script (bao gom ca goi lai
# process_dataset()) trong tien trinh con -> loi bootstrap
# ("An attempt has been made to start a new process before the current
# process has finished its bootstrapping phase") va lam MOI file bi mat
# semantic/graph features (rot ve nhanh loi, "Skipping graph features").
# Da xac nhan bug nay khi chay thu tren 111.897 file thuc te (PID 680970,
# dung sau ~20s, ~150 file dau deu bi loi semantic analysis).
def main():
    args = parse_args()
    default_shared, default_run = VOCAB_V7 if args.legacy_v7 else VOCAB_V8
    shared_vocab = args.shared_vocab or default_shared
    run_vocab = args.run_vocab or default_run
    canonicalize = not args.legacy_v7
    # Dung ban vocab RIENG cho lan chay nay - main_anchor_COMPLETE.py tu dong
    # luu/ghi de vocab file khi VocabUpdater promote token moi, neu dung chung
    # vocab goc se lam ban vocab dung cho cac pipeline khac bi thay doi.
    shutil.copy2(shared_vocab, run_vocab)

    config = PipelineConfig(
        vocab_file=run_vocab,
        base_dir=args.base_dir,
        output_dir=args.output_dir,
    )
    # Tat bo loc category -> khoi phuc dung hanh vi pipeline 952k goc (nhieu
    # slice/anchor moi file, khong roi vao fallback do category mismatch, marker
    # that duoc chen day du).
    config.ENABLE_CATEGORY_FILTER = False
    # Tuong minh: KHONG dung pattern-based labeling (mac dinh da la False) - giu
    # dung danh nhan theo ten thu muc nhu ban 952.126/13-dac-trung goc.
    config.ENABLE_PATTERN_BASED_LABELING = False
    # 2026-09-09: bat xu ly SONG SONG - ETA tuan tu do luc chay thu la ~69
    # gio (2.25s/file trung binh, chu yeu do retry solc nhieu version cho
    # file pragma cu + khong dung da luong cap file). Vocab tu dong chuyen
    # READ-ONLY trong worker (xem PipelineConfig.ENABLE_PARALLEL_PROCESSING).
    config.ENABLE_PARALLEL_PROCESSING = True
    # 2026-09-09: giam tu 12 xuong 8 sau khi phat hien 12 worker phinh len
    # ~7.3GB RAM/worker chi sau vai phut (thieu gc.collect() dinh ky trong
    # worker - da fix o main_anchor_COMPLETE.py::_process_file_worker(),
    # nhung giam so worker them de co dem an toan RAM tren he thong 31GB).
    config.PARALLEL_WORKERS = args.workers
    # 2026-11-10: moi contract (ID) chi slice 1 lan, nhan day du ghi vao cot
    # 'labels_all' - xem ContractAnalyzer._merge_duplicate_ids().
    config.MERGE_DUPLICATE_IDS = not args.no_merge_ids
    config.LABELS_CSV = args.labels_csv

    if not config.validate():
        print(f"LOI: validate config that bai. Vocab={config.VOCAB_FILE}  Base={config.BASE_DIR}")
        sys.exit(1)
    config.create_output_dir()
    config.print_config()

    analyzer = IntegratedVulnerabilityTokenizer(config)
    # v8: canonical hoa dinh danh (VAR_N/FUNC_N) - dung voi cach vocab v8 duoc
    # dung. --legacy-v7: tat, vocab mo giong ban 952k goc.
    analyzer.tokenizer.config.enable_identifier_canonicalization = canonicalize
    print(f"[run_952k_21features] vocab={run_vocab} (copy tu {shared_vocab}), "
          f"ENABLE_CATEGORY_FILTER=False, "
          f"ENABLE_PATTERN_BASED_LABELING=False (danh nhan theo thu muc), "
          f"enable_identifier_canonicalization={canonicalize}, "
          f"max_vocab_size={analyzer.tokenizer.config.max_vocab_size}")

    df_processed, dataloaders = analyzer.process_dataset()
    if df_processed is None or df_processed.empty:
        print("LOI: khong co du lieu duoc xu ly thanh cong!")
        sys.exit(1)
    print(f"HOAN TAT: {len(df_processed)} mau, luu tai {args.output_dir}")


if __name__ == "__main__":
    main()
