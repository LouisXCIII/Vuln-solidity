# Du doan dang ky TRUOC khi do (2026-11-13 00:25, truoc khi chay measure_v9.py)
Moc so sanh: co hien tai cua Ban 1 (FIX_V3=1, KEEP_OPS=1), vocab_v6_ops.
P1 <unk> (OOV so voi vocab) tren 1000 file pool chua thay: hien 0.016% -> v9 + RESERVED_EXT + PRESERVED_CANON + KEEP_UNITS: < 0.005%.
P2 SPLIT_PUNCT: do dai chuoi KHONG doi (thay 1:1). Entropy unigram tang ~ +0.4 bit/token.
P3 NUM_BUCKETS: do dai khong doi; entropy +0.05..0.1 bit/token.
P4 SEMANTIC_IDS: ty le VAR_n giam 2..4 diem %; do dai khong doi.
P5 RESERVED_EXT: ty le VAR_n+FUNC_n giam 0.1..0.5 diem %.
P6 Tat ca co tat: chuoi token GIONG HET tokenizer dev_slicefix (0 khac biet tren moi muc).
P7 Kiem tra tinh nang (decode): tat co -> mat it nhat: mo/dong ngoac, '.' vs ';', 2300, encodePacked, owner;
   bat het co -> 100% dac trung con khoi phuc duoc.
