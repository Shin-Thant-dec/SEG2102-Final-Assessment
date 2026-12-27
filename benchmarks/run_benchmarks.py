import argparse
import csv
import hashlib
import os
import random
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Dict, List

import psutil
from bson import json_util
from pymongo import MongoClient

from middleware.abac_policy import build_default_restaurant_policy
from middleware.secure_collection import IntegrityTamperError, SecureMongoCollection
from middleware.tiered_crypto import TieredCryptoEngine


def load_restaurant_corpus(json_path: str, scale_factor: int = 1) -> List[Dict[str, Any]]:
    """Loads restaurant.json (Extended JSON) and optionally scales it by cloning with fresh IDs."""
    records = []
    with open(json_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            doc = json_util.loads(line)
            doc.pop("_id", None)
            records.append(doc)

    scaled = []
    for copy_idx in range(scale_factor):
        for idx, doc in enumerate(records):
            cloned = dict(doc)
            if copy_idx > 0:
                cloned["name"] = f"{doc.get('name', 'Restaurant')}_{copy_idx}_{idx}"
                cloned["postcode"] = f"{doc.get('postcode', 'CF24 3JH')}_{copy_idx}"
            scaled.append(cloned)
    return scaled


def warmup_mongodb_connection(db) -> None:
    """Primes the TCP pool and WiredTiger cache so Config 1 does not absorb cold-start penalties."""
    db.command("ping")
    tmp = db["_bench_warmup_tmp"]
    tmp.drop()
    tmp.create_index("k")
    tmp.insert_many([{"k": f"w_{i}", "v": i} for i in range(50)])
    for i in range(25):
        _ = list(tmp.find({"k": f"w_{i}"}))
    tmp.drop()


def get_collection_storage_kb(db, col) -> Dict[str, float]:
    """Queries MongoDB storage and B-Tree index sizes in KB via $collStats (with collStats fallback)."""
    try:
        stats_doc = next(col.aggregate([{"$collStats": {"storageStats": {}}}]))
        st = stats_doc.get("storageStats", {})
    except Exception:
        st = db.command("collStats", col.name)

    return {
        "data_size_kb": round(st.get("size", 0) / 1024.0, 2),
        "storage_size_kb": round(st.get("storageSize", 0) / 1024.0, 2),
        "index_size_kb": round(st.get("totalIndexSize", 0) / 1024.0, 2),
    }


def compute_single_run_stats(latencies_ms: List[float], total_wall_sec: float, op_count: int) -> Dict[str, float]:
    sorted_lat = sorted(latencies_ms)
    p95_idx = min(len(sorted_lat) - 1, int(0.95 * len(sorted_lat)))
    return {
        "mean_ms": statistics.mean(sorted_lat),
        "p95_ms": sorted_lat[p95_idx],
        "throughput_ops_sec": op_count / max(total_wall_sec, 1e-6),
    }


def run_timed_trials(
    query_fn: Callable[[str], Any],
    query_postcodes: List[str],
    warmup_queries: int,
    num_runs: int,
) -> Dict[str, float]:
    """Executes untimed warm-up queries followed by repeated independent timed runs (mean +/- std)."""
    for pc in query_postcodes[: min(warmup_queries, len(query_postcodes))]:
        query_fn(pc)

    run_means: List[float] = []
    run_p95s: List[float] = []
    run_tps: List[float] = []

    for _ in range(num_runs):
        latencies = []
        t_start = time.perf_counter()
        for pc in query_postcodes:
            tq = time.perf_counter()
            query_fn(pc)
            latencies.append((time.perf_counter() - tq) * 1000.0)
        wall_sec = time.perf_counter() - t_start

        st = compute_single_run_stats(latencies, wall_sec, len(query_postcodes))
        run_means.append(st["mean_ms"])
        run_p95s.append(st["p95_ms"])
        run_tps.append(st["throughput_ops_sec"])

    mean_std = statistics.stdev(run_means) if len(run_means) > 1 else 0.0
    tps_std = statistics.stdev(run_tps) if len(run_tps) > 1 else 0.0

    return {
        "mean_ms": round(statistics.mean(run_means), 4),
        "std_ms": round(mean_std, 4),
        "p95_ms": round(statistics.mean(run_p95s), 4),
        "throughput_ops_sec": round(statistics.mean(run_tps), 2),
        "throughput_std": round(tps_std, 2),
    }


def load_panacea_modules():
    """Dynamically locates and imports PANACEA baseline modules."""
    src_matches = list(Path(".").rglob("mapper.py"))
    if not src_matches:
        raise FileNotFoundError("Could not locate PANACEA's mapper.py anywhere in the workspace.")
    chosen_mapper = next((p for p in src_matches if "local" in str(p).lower()), src_matches[0])
    panacea_root = str(chosen_mapper.parents[2].resolve())
    if panacea_root not in sys.path:
        sys.path.insert(0, panacea_root)

    from src.access_control_view.mapper import m as map_document
    from src.access_control_view.projector import projector_f, projector_m, projector_r
    from src.access_control_view.specification import random_policy

    return map_document, projector_m, projector_r, projector_f, random_policy


def benchmark_config1_default(
    db, docs: List[Dict[str, Any]], query_postcodes: List[str], warmup: int, runs: int
) -> Dict[str, Any]:
    """Configuration 1: Default Unencrypted MongoDB + B-Tree Indexes (postcode, name)."""
    col = db["bench_cfg1_default"]
    col.drop()
    col.create_index("postcode")
    col.create_index("name")

    proc = psutil.Process(os.getpid())
    _ = proc.cpu_percent(interval=None)
    t0 = time.perf_counter()
    col.insert_many([dict(d) for d in docs])
    write_sec = time.perf_counter() - t0
    storage = get_collection_storage_kb(db, col)

    def query_fn(pc: str):
        return list(col.find({"postcode": pc}))

    stats = run_timed_trials(query_fn, query_postcodes, warmup, runs)
    cpu_after = proc.cpu_percent(interval=None)
    mem_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

    return {
        "configuration": "Config 1: Default MongoDB (Plaintext)",
        "docs": len(docs),
        "bulk_write_ms": round(write_sec * 1000.0, 2),
        **stats,
        **storage,
        "cpu_pct": cpu_after,
        "rss_mem_mb": mem_mb,
    }


def benchmark_config2_panacea(
    db, docs: List[Dict[str, Any]], query_postcodes: List[str], warmup: int, runs: int
) -> Dict[str, Any]:
    """Configuration 2: Reproduced PANACEA In-Memory URP Decomposition + View Projection."""
    map_document, projector_m, projector_r, projector_f, random_policy = load_panacea_modules()

    col = db["bench_cfg2_panacea"]
    col.drop()
    # Aligned with Config 1 and Config 4 for fair bulk-write index parity
    col.create_index("postcode")
    col.create_index("name")

    proc = psutil.Process(os.getpid())
    _ = proc.cpu_percent(interval=None)
    t0 = time.perf_counter()
    col.insert_many([dict(d) for d in docs])
    write_sec = time.perf_counter() - t0
    storage = get_collection_storage_kb(db, col)

    arc = {"subject": {"id": "user123", "attributes": {"department": "sales"}}}
    co, crs, ppc, st = "all", "denials-take-precedence", "most-specific-overrides", "open"

    def query_fn(pc: str):
        raw_docs = list(col.find({"postcode": pc}))
        mapped_documents = []
        for doc in raw_docs:
            mapped_documents.extend(map_document(doc))
        if mapped_documents:
            for _urp_id, urp in mapped_documents:
                random_policy(urp)
            sec_map_dus = projector_m(mapped_documents, arc, co, crs)
            sec_reduces_data_units = {
                key: projector_r(urps, key) for key, urps in sec_map_dus.items()
            }
            return {
                key: projector_f(du, arc, co, crs, ppc, st)
                for key, du in sec_reduces_data_units.items()
            }
        return {}

    stats = run_timed_trials(query_fn, query_postcodes, warmup, runs)
    cpu_after = proc.cpu_percent(interval=None)
    mem_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

    return {
        "configuration": "Config 2: Reproduced PANACEA (Plaintext ABAC)",
        "docs": len(docs),
        "bulk_write_ms": round(write_sec * 1000.0, 2),
        **stats,
        **storage,
        "cpu_pct": cpu_after,
        "rss_mem_mb": mem_mb,
    }


def benchmark_config3_uniform_csfle(
    db,
    docs: List[Dict[str, Any]],
    query_postcodes: List[str],
    crypto: TieredCryptoEngine,
    warmup: int,
    runs: int,
) -> Dict[str, Any]:
    """Configuration 3: Uniform Randomized AES-256-GCM CSFLE (No Deterministic Index)."""
    col = db["bench_cfg3_uniform_csfle"]
    col.drop()
    restricted_fields = ["name", "postcode", "address", "address line 2", "URL"]

    proc = psutil.Process(os.getpid())
    _ = proc.cpu_percent(interval=None)
    t0 = time.perf_counter()
    encrypted_batch = []
    for d in docs:
        enc_doc = {}
        for k, v in d.items():
            enc_doc[k] = crypto.encrypt_tier3_randomized(k, v) if k in restricted_fields else v
        encrypted_batch.append(enc_doc)
    col.insert_many(encrypted_batch)
    write_sec = time.perf_counter() - t0
    storage = get_collection_storage_kb(db, col)

    def query_fn(pc: str):
        matches = []
        for raw_doc in col.find({}):
            dec_pc = crypto.decrypt_tier3_randomized("postcode", raw_doc.get("postcode"))
            if dec_pc == pc:
                for rf in restricted_fields:
                    if rf in raw_doc:
                        raw_doc[rf] = crypto.decrypt_tier3_randomized(rf, raw_doc[rf])
                matches.append(raw_doc)
        return matches

    stats = run_timed_trials(query_fn, query_postcodes, warmup, runs)
    cpu_after = proc.cpu_percent(interval=None)
    mem_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

    return {
        "configuration": "Config 3: Uniform CSFLE (All AES-256-GCM)",
        "docs": len(docs),
        "bulk_write_ms": round(write_sec * 1000.0, 2),
        **stats,
        **storage,
        "cpu_pct": cpu_after,
        "rss_mem_mb": mem_mb,
    }


def benchmark_config4_proposed(
    db,
    docs: List[Dict[str, Any]],
    query_postcodes: List[str],
    crypto: TieredCryptoEngine,
    warmup: int,
    runs: int,
) -> Dict[str, Any]:
    """Configuration 4: Proposed Sensitivity-Tiered FLE + ABAC + Canonical '_hmac'."""
    col = db["bench_cfg4_proposed"]
    col.drop()
    policy = build_default_restaurant_policy()
    secure_col = SecureMongoCollection(col, crypto, policy)
    secure_col.ensure_tier2_indexes()

    auditor = {"id": "auditor01", "attributes": {"role": "auditor"}}

    proc = psutil.Process(os.getpid())
    _ = proc.cpu_percent(interval=None)
    t0 = time.perf_counter()
    secure_col.insert_many([dict(d) for d in docs])
    write_sec = time.perf_counter() - t0
    storage = get_collection_storage_kb(db, col)

    def query_fn(pc: str):
        return secure_col.find({"postcode": pc}, auditor)

    stats = run_timed_trials(query_fn, query_postcodes, warmup, runs)
    cpu_after = proc.cpu_percent(interval=None)
    mem_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

    return {
        "configuration": "Config 4: Proposed Tiered FLE + ABAC + HMAC",
        "docs": len(docs),
        "bulk_write_ms": round(write_sec * 1000.0, 2),
        **stats,
        **storage,
        "cpu_pct": cpu_after,
        "rss_mem_mb": mem_mb,
    }


def run_concurrency_sweep(
    db,
    doc_count: int,
    query_postcodes: List[str],
    crypto: TieredCryptoEngine,
    thread_levels: List[int],
    conc_queries: int,
) -> List[Dict[str, Any]]:
    """Evaluates multi-threaded client concurrency across all 4 populated configurations (RQ1)."""
    map_document, projector_m, projector_r, projector_f, random_policy = load_panacea_modules()
    policy = build_default_restaurant_policy()
    secure_col = SecureMongoCollection(db["bench_cfg4_proposed"], crypto, policy)
    auditor = {"id": "auditor01", "attributes": {"role": "auditor"}}
    restricted_fields = ["name", "postcode", "address", "address line 2", "URL"]
    arc = {"subject": {"id": "user123", "attributes": {"department": "sales"}}}
    co, crs, ppc, st = "all", "denials-take-precedence", "most-specific-overrides", "open"

    col1 = db["bench_cfg1_default"]
    col2 = db["bench_cfg2_panacea"]
    col3 = db["bench_cfg3_uniform_csfle"]

    def q_cfg1(pc: str):
        return list(col1.find({"postcode": pc}))

    def q_cfg2(pc: str):
        raw_docs = list(col2.find({"postcode": pc}))
        mapped = []
        for doc in raw_docs:
            mapped.extend(map_document(doc))
        if mapped:
            for _urp_id, urp in mapped:
                random_policy(urp)
            sec_map = projector_m(mapped, arc, co, crs)
            sec_red = {k: projector_r(u, k) for k, u in sec_map.items()}
            return {k: projector_f(du, arc, co, crs, ppc, st) for k, du in sec_red.items()}
        return {}

    def q_cfg3(pc: str):
        matches = []
        raw_docs = list(col3.find({}).batch_size(10000))
        for raw_doc in raw_docs:
            if crypto.decrypt_tier3_randomized("postcode", raw_doc.get("postcode")) == pc:
                for rf in restricted_fields:
                    if rf in raw_doc:
                        raw_doc[rf] = crypto.decrypt_tier3_randomized(rf, raw_doc[rf])
                matches.append(raw_doc)
        return matches

    def q_cfg4(pc: str):
        return secure_col.find({"postcode": pc}, auditor)

    configs = [
        ("Config 1: Default MongoDB (Plaintext)", q_cfg1),
        ("Config 2: Reproduced PANACEA (Plaintext ABAC)", q_cfg2),
        ("Config 3: Uniform CSFLE (All AES-256-GCM)", q_cfg3),
        ("Config 4: Proposed Tiered FLE + ABAC + HMAC", q_cfg4),
    ]

    workload = [query_postcodes[i % len(query_postcodes)] for i in range(conc_queries)]
    rows: List[Dict[str, Any]] = []

    for label, fn in configs:
        # Short warm-up before sweeping threads
        for pc in workload[:10]:
            fn(pc)

        for threads in thread_levels:
            def timed_call(pc: str) -> float:
                tq = time.perf_counter()
                fn(pc)
                return (time.perf_counter() - tq) * 1000.0

            t_wall = time.perf_counter()
            with ThreadPoolExecutor(max_workers=threads) as executor:
                latencies = list(executor.map(timed_call, workload))
            wall_sec = time.perf_counter() - t_wall

            single_stats = compute_single_run_stats(latencies, wall_sec, len(workload))
            rows.append(
                {
                    "configuration": label,
                    "docs": doc_count,
                    "threads": threads,
                    "queries": len(workload),
                    "mean_ms": round(single_stats["mean_ms"], 4),
                    "p95_ms": round(single_stats["p95_ms"], 4),
                    "throughput_ops_sec": round(single_stats["throughput_ops_sec"], 2),
                }
            )

    return rows


def run_ablation_and_security_validation(
    db,
    query_postcodes: List[str],
    crypto: TieredCryptoEngine,
    warmup: int,
    runs: int,
) -> List[Dict[str, Any]]:
    """Runs RQ2 (Security/Tamper Validation) and RQ3 (Component Ablation Study)."""
    policy = build_default_restaurant_policy()
    col = db["bench_cfg4_proposed"]
    secure_col = SecureMongoCollection(col, crypto, policy)

    # 1. RQ2 Security Validation: Unauthorized access probes (Sales & Guest)
    sales_user = {"id": "sales01", "attributes": {"department": "sales"}}
    guest_user = {"id": "guest01", "attributes": {"role": "guest"}}
    leaks = 0
    probes = 0
    for pc in query_postcodes[:50]:
        for doc in secure_col.find({"postcode": pc}, sales_user):
            probes += 1
            if doc.get("address") != "[REDACTED]" or doc.get("URL") != "[REDACTED]":
                leaks += 1
        for doc in secure_col.find({"postcode": pc}, guest_user):
            probes += 1
            if doc.get("name") != "[REDACTED]" or doc.get("address") != "[REDACTED]":
                leaks += 1

    # 2. RQ2 Tamper Validation: Flip a field directly in MongoDB on 25 documents
    sample_raw = list(col.find({}).limit(25))
    caught = 0
    for raw in sample_raw:
        orig_rating = raw.get("rating")
        col.update_one({"_id": raw["_id"]}, {"$set": {"rating": -999}})
        try:
            secure_col.find({"_id": raw["_id"]}, {"id": "auditor01", "attributes": {"role": "auditor"}})
        except IntegrityTamperError:
            caught += 1
        finally:
            col.update_one({"_id": raw["_id"]}, {"$set": {"rating": orig_rating}})

    print(
        f"\n[RQ2 Security Validation] Unauthorized Probes: {probes} | Field Leaks: {leaks} "
        f"(Leakage Rate: {leaks / max(probes, 1) * 100:.1f}%)"
    )
    print(
        f"[RQ2 Tamper Validation]   Tampered Docs: {len(sample_raw)} | Caught: {caught} "
        f"(Detection Rate: {caught / max(len(sample_raw), 1) * 100:.1f}%)"
    )

    # 3. RQ3 Component Ablation Study (aligned with full Config 4 field decryption & ABAC checks)
    ablation_rows = []
    auditor = {"id": "auditor01", "attributes": {"role": "auditor"}}
    tier3_fields = ("address", "address line 2", "URL")

    steps = [
        ("Step 0: Plaintext + B-Tree Index", False, False, False, False),
        ("Step 1: + Tier 2 Deterministic HMAC Index", True, False, False, False),
        ("Step 2: + Tier 3 Randomized AES-256-GCM", True, True, False, False),
        ("Step 3: + Runtime ABAC Policy Filtering", True, True, True, False),
        ("Step 4: + Canonical '_hmac' Tamper Check (Full Config 4)", True, True, True, True),
    ]

    for label, use_t2, use_t3, use_abac, use_hmac in steps:
        target_col = col if use_t2 else db["bench_cfg1_default"]

        def make_ablation_fn(tcol, f_t2, f_t3, f_abac, f_hmac):
            def _fn(pc: str):
                q_val = crypto.encrypt_tier2_deterministic("postcode", pc) if f_t2 else pc
                raw_docs = list(tcol.find({"postcode": q_val}))
                for rdoc in raw_docs:
                    if f_hmac:
                        _ = crypto.verify_canonical_hmac(rdoc)
                    if f_abac:
                        for k in rdoc:
                            if k != "_hmac":
                                _ = policy.evaluate(auditor, k, rdoc)
                    if f_t3:
                        for tf in tier3_fields:
                            if tf in rdoc:
                                _ = crypto.decrypt_tier3_randomized(tf, rdoc[tf])
                return raw_docs
            return _fn

        ablation_fn = make_ablation_fn(target_col, use_t2, use_t3, use_abac, use_hmac)
        stats = run_timed_trials(ablation_fn, query_postcodes, warmup, runs)
        ablation_rows.append({"ablation_step": label, **stats})

    return ablation_rows


def main():
    parser = argparse.ArgumentParser(description="SEG2102 4-Configuration Benchmark & Ablation Runner")
    parser.add_argument("--scale", type=int, default=1, help="Dataset scale multiplier (1 = 2,548 docs, 4 = ~10k docs)")
    parser.add_argument("--queries", type=int, default=200, help="Number of timed equality queries per run")
    parser.add_argument("--warmup", type=int, default=25, help="Untimed warm-up queries before each timed trial")
    parser.add_argument("--runs", type=int, default=3, help="Number of repeated independent runs for mean +/- std")
    parser.add_argument("--threads", type=str, default="1,4,8,16", help="Comma-separated thread counts for concurrency sweep")
    parser.add_argument("--conc-queries", type=int, default=80, help="Total queries per concurrency level")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for deterministic reproducibility")
    args = parser.parse_args()

    random.seed(args.seed)
    thread_levels = [int(x.strip()) for x in args.threads.split(",") if x.strip()]

    client = MongoClient(
        "mongodb://admin:admin_password_2026@localhost:27017/?authSource=admin",
        maxPoolSize=max(50, max(thread_levels) * 2),
        socketTimeoutMS=120000,
        connectTimeoutMS=30000,
        serverSelectionTimeoutMS=30000,
    )
    db = client["panacea_db"]
    warmup_mongodb_connection(db)

    matches = list(Path(".").rglob("restaurant.json"))
    if not matches:
        raise FileNotFoundError("Could not locate 'restaurant.json' anywhere in the workspace.")
    corpus_path = str(matches[0])
    docs = load_restaurant_corpus(corpus_path, scale_factor=args.scale)

    postcodes = [d["postcode"] for d in docs if "postcode" in d]
    rng = random.Random(args.seed)
    query_postcodes = [rng.choice(postcodes) for _ in range(args.queries)]

    # Deterministic 256-bit Master KEK derived from --seed for reproducible benchmark runs
    kek = hashlib.sha256(f"seg2102-benchmark-seed-{args.seed}".encode("utf-8")).digest()
    crypto = TieredCryptoEngine(master_kek=kek)

    print(
        f"Loaded {len(docs)} documents from '{corpus_path}' (scale={args.scale}x, seed={args.seed}).\n"
        f"Config: {args.warmup} warm-up queries | {args.runs} independent runs x {args.queries} queries | "
        f"Concurrency threads: {thread_levels}\n"
    )

    results = [
        benchmark_config1_default(db, docs, query_postcodes, args.warmup, args.runs),
        benchmark_config2_panacea(db, docs, query_postcodes, args.warmup, args.runs),
        benchmark_config3_uniform_csfle(db, docs, query_postcodes, crypto, args.warmup, args.runs),
        benchmark_config4_proposed(db, docs, query_postcodes, crypto, args.warmup, args.runs),
    ]

    os.makedirs("results", exist_ok=True)
    main_csv = f"results/benchmark_configs_scale{args.scale}.csv"
    with open(main_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(results[0].keys()))
        writer.writeheader()
        writer.writerows(results)

    print("=== TABLE II: 4-CONFIGURATION BENCHMARK SUMMARY (WARMED, REPEATED RUNS) ===")
    for row in results:
        print(
            f"{row['configuration']:<48} | Write: {row['bulk_write_ms']:>8.2f} ms | "
            f"Mean: {row['mean_ms']:>7.3f} +/- {row['std_ms']:>5.3f} ms | "
            f"p95: {row['p95_ms']:>7.3f} ms | Ops/s: {row['throughput_ops_sec']:>7.2f} | "
            f"Data: {row['data_size_kb']:>7.1f} KB | Idx: {row['index_size_kb']:>6.1f} KB"
        )

    ablation_rows = run_ablation_and_security_validation(db, query_postcodes, crypto, args.warmup, args.runs)
    ablation_csv = f"results/ablation_study_scale{args.scale}.csv"
    with open(ablation_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(ablation_rows[0].keys()))
        writer.writeheader()
        writer.writerows(ablation_rows)

    print("\n=== TABLE III: COMPONENT ABLATION SUMMARY ===")
    for row in ablation_rows:
        print(
            f"{row['ablation_step']:<58} | Mean: {row['mean_ms']:>7.3f} +/- {row['std_ms']:>5.3f} ms | "
            f"p95: {row['p95_ms']:>7.3f} ms | Ops/s: {row['throughput_ops_sec']:>7.2f}"
        )

    conc_rows = run_concurrency_sweep(db, len(docs), query_postcodes, crypto, thread_levels, args.conc_queries)
    conc_csv = f"results/concurrency_sweep_scale{args.scale}.csv"
    with open(conc_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(conc_rows[0].keys()))
        writer.writeheader()
        writer.writerows(conc_rows)

    print("\n=== TABLE IV: MULTI-THREADED CONCURRENCY SWEEP ===")
    for row in conc_rows:
        print(
            f"{row['configuration']:<48} | Threads: {row['threads']:>2d} | "
            f"Mean: {row['mean_ms']:>7.3f} ms | p95: {row['p95_ms']:>7.3f} ms | "
            f"Ops/s: {row['throughput_ops_sec']:>8.2f}"
        )

    print(f"\nSaved raw CSV logs to:\n  - {main_csv}\n  - {ablation_csv}\n  - {conc_csv}")


if __name__ == "__main__":
    main()