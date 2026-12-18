"""GNX-P1600 v2.1 experimental analysis services used by the GUI."""
from __future__ import annotations
import json, random, statistics, os, tempfile
from datetime import datetime, timezone
from pathlib import Path
from .engine import gnx_p1600_v2_1 as g

# Reports are written to a per-user writable location, not beside the
# executable/source (which may be protected or synchronized by Windows).
def _user_data_root() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(base) / "GABX TECHNOLOGY" / "GABX NEXUS-CRYPT"

APP_ROOT = Path(__file__).resolve().parent.parent
REPORT_DIR = _user_data_root() / "REPORTS" / "CRYPTANALYSIS"
TOTAL_BITS = 1600

def _state(rng):
    return [rng.getrandbits(64) for _ in range(g.WORDS)]

def _to_int(state):
    return sum(word << (64 * i) for i, word in enumerate(state))

def _save(report, filename):
    report["created_utc"] = datetime.now(timezone.utc).isoformat()
    payload = json.dumps(report, indent=4, ensure_ascii=False)
    # Atomic write in the destination directory: avoid partially written reports.
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    path = REPORT_DIR / filename
    fd, temp_name = tempfile.mkstemp(prefix=path.stem + "_", suffix=".tmp", dir=str(REPORT_DIR))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
    except Exception:
        try: os.unlink(temp_name)
        except OSError: pass
        raise
    report["report_file"] = str(path)
    return report

def run_avalanche(progress=None):
    rng = random.Random(20261208)
    state = _state(rng)
    baseline = _to_int(g.permute(state))
    distances = []
    for bit in range(TOTAL_BITS):
        changed = state.copy(); changed[bit // 64] ^= 1 << (bit % 64)
        distances.append((baseline ^ _to_int(g.permute(changed))).bit_count())
        if progress and (bit + 1) % 100 == 0: progress(f"Avalanche : {bit+1}/1600 bits")
    mean = statistics.mean(distances)
    report = {"engine":"GNX-P1600 Cryptanalysis Center", "analysis":"Single-bit avalanche", "version":"1.0", "target":"GNX-P1600 v2.1", "input_bits":1600, "trials":len(distances), "mean_changed_bits":mean, "mean_avalanche_percent":mean/1600*100, "minimum_changed_bits":min(distances), "maximum_changed_bits":max(distances), "interpretation":"Mesure expérimentale de diffusion de la permutation ; ne constitue pas une preuve de sécurité."}
    return _save(report, "avalanche_test.json")

def run_differential(progress=None):
    rng = random.Random(20261208); base_samples = 4
    distances=[]; output_counts=[0]*TOTAL_BITS
    for sample in range(base_samples):
        state=_state(rng); base=_to_int(g.permute(state))
        for bit in range(TOTAL_BITS):
            modified=state.copy(); modified[bit//64] ^= 1 << (bit%64)
            diff=base ^ _to_int(g.permute(modified)); distances.append(diff.bit_count())
            while diff:
                low=diff & -diff; output_counts[low.bit_length()-1]+=1; diff ^= low
        if progress: progress(f"Différentielle : état {sample+1}/{base_samples} terminé")
    mean=statistics.mean(distances)
    report={"engine":"GNX-P1600 Cryptanalysis Center", "analysis":"Differential propagation screening", "version":"1.0", "target":"GNX-P1600 v2.1", "seed":20261208, "base_samples":base_samples, "input_bits":1600, "differential_trials":len(distances), "mean_output_difference_bits":mean, "mean_output_difference_percent":mean/1600*100, "standard_deviation":statistics.pstdev(distances), "minimum_output_difference_bits":min(distances), "maximum_output_difference_bits":max(distances), "output_bit_frequency_min":min(output_counts), "output_bit_frequency_max":max(output_counts), "output_bit_frequency_mean":statistics.mean(output_counts), "interpretation":"Mesure expérimentale de propagation différentielle ; ce n'est pas une cryptanalyse différentielle complète ni une preuve de sécurité."}
    return _save(report,"differential_test.json")

def run_linear(progress=None):
    rng=random.Random(20261208); samples=512; pair_count=128
    pairs=[(rng.getrandbits(TOTAL_BITS),rng.getrandbits(TOTAL_BITS)) for _ in range(pair_count)]
    counts=[[0,0] for _ in range(pair_count)]
    for sample in range(samples):
        iv=_to_int(_state(rng)); ov=_to_int(g.permute([(iv>>(64*i))&((1<<64)-1) for i in range(g.WORDS)]))
        for i,(im,om) in enumerate(pairs):
            parity=((iv&im).bit_count() ^ (ov&om).bit_count()) & 1
            counts[i][parity]+=1
        if progress and (sample+1)%64==0: progress(f"Linéaire : {sample+1}/{samples} états")
    results=[]
    for i,((im,om),(matches,mismatches)) in enumerate(zip(pairs,counts),1):
        corr=(matches-mismatches)/samples
        results.append({"relation":i,"input_mask_hex":f"0x{im:0400x}","output_mask_hex":f"0x{om:0400x}","matches":matches,"mismatches":mismatches,"correlation":corr,"absolute_bias":abs(corr)/2})
    biases=[x['absolute_bias'] for x in results]
    strongest=sorted(results,key=lambda x:x['absolute_bias'],reverse=True)[:10]
    report={"engine":"GNX-P1600 Cryptanalysis Center", "analysis":"Sampled linear approximation screening", "version":"1.0", "target":"GNX-P1600 v2.1", "seed":20261208,"samples":samples,"linear_relations_tested":pair_count,"mean_absolute_bias":statistics.mean(biases),"maximum_absolute_bias":max(biases),"minimum_absolute_bias":min(biases),"strongest_relations":strongest,"interpretation":"Dépistage statistique sur masques aléatoires ; les biais observés nécessitent une validation indépendante et ne constituent pas une preuve de vulnérabilité ou de sécurité."}
    return _save(report,"linear_test.json")

ANALYSES={"avalanche":run_avalanche,"differential":run_differential,"linear":run_linear}
