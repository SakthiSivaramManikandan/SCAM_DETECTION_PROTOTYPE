"""Evaluate the detection module on the validation set (to choose thresholds) and on the real
test set (to report results). Usage: python evaluate.py"""
import json, sys, time
import numpy as np, pandas as pd
from app import db
from app.detector import Detector, TYPE_MAP
import app.detector as D

BACK = {"fake_officials": "authority_impersonation", "fake_bank": "authority_impersonation", "virtual_kidnapping": "authority_impersonation",
        "fake_fine": "authority_impersonation", "parcel": "delivery_phishing", "account_phishing": "account_phishing",
        "investment": "investment_scam", "recovery": "investment_scam", "fake_job": "job_task_scam", "task_scam": "job_task_scam",
        "money_mule": "money_mule", "rental": "rental_fraud", "other": "other_spam"}

def run(det, df):
    out = [det.analyse(t) for t in df["text"]]
    return pd.DataFrame(out)

def main():
    con = db.connect(); db.init(con)
    det = Detector(); det.train(); det.load_knowledge(con)
    val = pd.read_csv("data/val.csv"); test = pd.read_csv("data/test.csv")
    test = test[test.label.isin(["scam", "legitimate"])]
    rv = run(det, val)
    y = (val.label == "scam").values
    print("== threshold search on validation (scam = score >= t)")
    for t in [0.4, 0.5, 0.6, 0.7, 0.8]:
        pred = rv.score.values >= t
        fa = (pred & ~y).sum(); rec = (pred & y).sum() / y.sum()
        print(f"t={t:.1f} recall={rec:.3f} false alarms={fa}/{(~y).sum()}")
    rt = run(det, test)
    res = {}
    ncsu = (test.source == "real_public_ncsu").values; phone = (test.source == "collected_phone").values
    ys = (test.label == "scam").values
    flag = rt.verdict.isin(["scam", "suspicious"]).values
    scam_only = (rt.verdict == "scam").values
    p_svm = rt.model_probability.values >= 0.5
    vleg = (val.label == "legitimate") & (val.source == "synthetic")
    rvl = rv[vleg.values]
    res["svm_only"] = {"real_scams_caught": float(p_svm[ncsu].mean()), "phone_scams": int(p_svm[phone & ys].sum()),
                       "fa_real_legit": int(p_svm[phone & ~ys].sum()), "fa_lookalike": int((rvl.model_probability >= 0.5).sum())}
    res["hybrid_flagged"] = {"real_scams_caught": float(flag[ncsu].mean()), "phone_scams": int(flag[phone & ys].sum()),
                             "fa_real_legit": int(flag[phone & ~ys].sum()), "fa_lookalike": int(rvl.verdict.isin(["scam", "suspicious"]).sum())}
    res["hybrid_scam_only"] = {"real_scams_caught": float(scam_only[ncsu].mean()), "phone_scams": int(scam_only[phone & ys].sum()),
                               "fa_real_legit": int(scam_only[phone & ~ys].sum()), "fa_lookalike": int((rvl.verdict == "scam").sum())}
    # precision on real test + look-alike legitimate messages
    tp = flag[ys].sum(); fp = flag[~ys].sum() + rvl.verdict.isin(["scam", "suspicious"]).sum()
    res["precision_real_plus_lookalike"] = float(tp / (tp + fp))
    res["recall_all_real"] = float(flag[ys].mean())
    # scam type
    sc = ys & flag
    pred_t = rt.scam_type[sc].map(BACK); true_t = test.scam_type[sc]
    res["type_accuracy"] = float((pred_t.values == true_t.values).mean())
    res["type_n"] = int(sc.sum())
    # per language
    for lang in ["en", "lt", "ru"]:
        m = (test.language == lang).values & ys
        if m.sum(): res[f"recall_{lang}"] = [int(flag[m].sum()), int(m.sum())]
    # speed
    ms = rt.duration_ms.values
    res["ms_mean"] = float(ms.mean()); res["ms_p95"] = float(np.percentile(ms, 95))
    res["warning_sign_coverage"] = float((rt[ys & flag].warning_signs.map(len) > 0).mean())
    res["languages_detected"] = (rt.language.values == test.language.values).mean()
    print(json.dumps(res, indent=1, default=float))
    rt.assign(text=test.text.values, label=test.label.values, true_type=test.scam_type.values, source=test.source.values)\
      .to_csv("eval_test_predictions.csv", index=False)
    json.dump(res, open("eval_results.json", "w"), indent=1, default=float)

if __name__ == "__main__":
    main()
