# Trains and compares host-name phishing models on the registrable-domain-disjoint split.
#   python ml/training/train_host_model.py <features.jsonl> <output_dir>
# Candidates: logistic regression on numeric features; XGBoost on numeric features; logistic regression on hashed
# character n-grams; XGBoost on numeric features plus the out-of-fold n-gram score. The choice and the decision
# thresholds are made on the VALIDATION split only; the test split is reported once.
import json, sys, hashlib, datetime
import numpy as np
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score, brier_score_loss, log_loss
import sklearn, xgboost as xgb

BUCKETS = 1 << 18
SEED = 20261130
features_path, out_dir = sys.argv[1], sys.argv[2]
rows = [json.loads(line) for line in open(features_path, encoding='utf-8')]
y = np.array([r['y'] for r in rows]); split = np.array([r['s'] for r in rows]); fold = np.array([r['f'] for r in rows])
num = np.array([r['n'] for r in rows], dtype=np.float32)

indptr = np.zeros(len(rows) + 1, dtype=np.int64)
for i, r in enumerate(rows): indptr[i + 1] = indptr[i] + len(r['g'])
indices = np.fromiter((g for r in rows for g in r['g']), dtype=np.int32, count=indptr[-1])
data = np.concatenate([np.full(len(r['g']), 1.0 / np.sqrt(max(1, len(r['g']))), dtype=np.float32) for r in rows])
grams = csr_matrix((data, indices, indptr), shape=(len(rows), BUCKETS))

tr, va, te = (split == 'train'), (split == 'validation'), (split == 'test')
print('rows', len(rows), 'train', tr.sum(), 'validation', va.sum(), 'test', te.sum(), 'phishing share train', round(y[tr].mean(), 4))

def metrics(truth, prob, threshold):
    pred = prob >= threshold
    tp = int(((truth == 1) & pred).sum()); fp = int(((truth == 0) & pred).sum()); tn = int(((truth == 0) & ~pred).sum()); fn = int(((truth == 1) & ~pred).sum())
    prec = tp / max(1, tp + fp); rec = tp / max(1, tp + fn); spec = tn / max(1, tn + fp); nprec = tn / max(1, tn + fn)
    f1 = 2 * prec * rec / max(1e-9, prec + rec); nf1 = 2 * nprec * spec / max(1e-9, nprec + spec)
    return dict(threshold=round(float(threshold), 4), accuracy=round((tp + tn) / len(truth), 4), precision=round(prec, 4), phishingRecall=round(rec, 4), legitimateRecall=round(spec, 4),
                macroF1=round((f1 + nf1) / 2, 4), falsePositiveRate=round(fp / max(1, fp + tn), 4), falseNegativeRate=round(fn / max(1, fn + tp), 4), confusion=dict(tp=tp, fp=fp, tn=tn, fn=fn))

def threshold_for_fpr(prob, truth, fpr):
    return float(np.quantile(prob[truth == 0], 1 - fpr))

# A: logistic regression on numeric features
mean = num[tr].mean(axis=0); std = num[tr].std(axis=0); std[std == 0] = 1
lr_num = LogisticRegression(max_iter=400, C=1.0).fit((num[tr] - mean) / std, y[tr])
p_a = lr_num.predict_proba((num - mean) / std)[:, 1]

# C: logistic regression on hashed n-grams; out-of-fold scores on train for stacking
def fit_grams(mask):
    return LogisticRegression(max_iter=300, C=6.0, solver='liblinear').fit(grams[mask], y[mask])
gram_model = fit_grams(tr)
p_c = gram_model.predict_proba(grams)[:, 1]
oof = p_c.copy()
for k in range(5):
    model = fit_grams(tr & (fold != k))
    part = tr & (fold == k)
    oof[part] = model.predict_proba(grams[part])[:, 1]

params = dict(objective='binary:logistic', eval_metric='logloss', max_depth=6, eta=0.08, subsample=0.85, colsample_bytree=0.9, min_child_weight=4, reg_lambda=2.0, seed=SEED, nthread=8)
def boost(x_train, x_all):
    booster = xgb.train(params, xgb.DMatrix(x_train[tr], label=y[tr]), num_boost_round=600, evals=[(xgb.DMatrix(x_train[va], label=y[va]), 'v')], early_stopping_rounds=30, verbose_eval=False)
    rounds = booster.best_iteration + 1
    booster = booster[:rounds]
    return booster, booster.predict(xgb.DMatrix(x_all))

# B: XGBoost numeric;  D: XGBoost numeric + n-gram score
bst_b, p_b = boost(num, num)
stack_train = np.column_stack([num, oof]).astype(np.float32)
stack_all = np.column_stack([num, p_c]).astype(np.float32)
bst_d, _ = boost(stack_train, stack_train)
p_d = bst_d.predict(xgb.DMatrix(stack_all))

candidates = {'logistic_numeric': p_a, 'xgboost_numeric': p_b, 'logistic_ngram': p_c, 'xgboost_numeric_plus_ngram': p_d}
comparison = {}
for name, prob in candidates.items():
    t05 = threshold_for_fpr(prob[va], y[va], 0.05)
    comparison[name] = dict(validationLogLoss=round(float(log_loss(y[va], prob[va])), 4), validationAuc=round(float(roc_auc_score(y[va], prob[va])), 4),
                            validationRecallAtFpr5=metrics(y[va], prob[va], t05)['phishingRecall'])
    print(name, comparison[name])
chosen = min(candidates, key=lambda n: comparison[n]['validationLogLoss'])
print('chosen on validation:', chosen)

# Platt calibration on validation for the chosen candidate
def logit(p): p = np.clip(p, 1e-7, 1 - 1e-7); return np.log(p / (1 - p))
platt = LogisticRegression(C=1e6, max_iter=200).fit(logit(candidates[chosen][va]).reshape(-1, 1), y[va])
a, b = float(platt.coef_[0][0]), float(platt.intercept_[0])
cal = 1 / (1 + np.exp(-(a * logit(candidates[chosen]) + b)))

# Thresholds from validation: "high" = 1% false positives, "elevated" = 5%.
high = threshold_for_fpr(cal[va], y[va], 0.01); elevated = threshold_for_fpr(cal[va], y[va], 0.05)

def ece(truth, prob, bins=10):
    total = 0.0; table = []
    for i in range(bins):
        m = (prob >= i / bins) & ((prob < (i + 1) / bins) | (i == bins - 1))
        if m.sum():
            total += m.mean() * abs(prob[m].mean() - truth[m].mean())
            table.append(dict(bin=f'{i / bins:.1f}-{(i + 1) / bins:.1f}', n=int(m.sum()), meanPredicted=round(float(prob[m].mean()), 4), observedPhishing=round(float(truth[m].mean()), 4)))
    return round(float(total), 4), table

test_ece, table = ece(y[te], cal[te])
evaluation = dict(
    split='registrable-domain-disjoint; distinct (host,label) rows', trainRows=int(tr.sum()), validationRows=int(va.sum()), testRows=int(te.sum()),
    testPhishing=int(y[te].sum()), testLegitimate=int((y[te] == 0).sum()),
    candidateComparisonOnValidation=comparison, chosen=chosen,
    test=dict(atHalf=metrics(y[te], cal[te], 0.5), atHighThreshold=metrics(y[te], cal[te], high), atElevatedThreshold=metrics(y[te], cal[te], elevated),
              rocAuc=round(float(roc_auc_score(y[te], cal[te])), 4), brier=round(float(brier_score_loss(y[te], cal[te])), 4), expectedCalibrationError=test_ece, calibration=table),
    allCandidatesTestAtHalf={name: metrics(y[te], prob[te], 0.5) for name, prob in candidates.items()})

# Export: only what inference needs for the chosen candidate.
def dump_trees(booster):
    return [json.loads(t) for t in booster.get_dump(dump_format='json')]
model = dict(name='trustlayer-host-model', version='3.0.0', kind=chosen, buckets=BUCKETS, calibration=dict(slope=a, intercept=b), thresholds=dict(high=high, elevated=elevated))
if chosen in ('logistic_ngram', 'xgboost_numeric_plus_ngram'):
    w = gram_model.coef_[0]; keep = np.nonzero(np.abs(w) > 0.004)[0]
    model['ngram'] = dict(intercept=float(gram_model.intercept_[0]), indices=keep.tolist(), weights=[round(float(v), 4) for v in w[keep]])
if chosen.startswith('xgboost'):
    booster = bst_d if chosen.endswith('ngram') else bst_b
    cfg = json.loads(booster.save_config())
    base = float(str(cfg['learner']['learner_model_param']['base_score']).strip('[]'))
    model['trees'] = dump_trees(booster); model['baseMargin'] = float(np.log(base / (1 - base)))
if chosen == 'logistic_numeric':
    model['logistic'] = dict(mean=mean.tolist(), std=std.tolist(), weights=lr_num.coef_[0].tolist(), intercept=float(lr_num.intercept_[0]))

# Parity sample: the JavaScript inference must reproduce these probabilities.
sample = np.where(te)[0][:200]
parity = [dict(n=rows[i]['n'], g=rows[i]['g'], p=round(float(cal[i]), 6)) for i in sample]

import os
os.makedirs(out_dir, exist_ok=True)
blob = json.dumps(model, separators=(',', ':'))
open(f'{out_dir}/model.json', 'x', encoding='utf-8').write(blob)
open(f'{out_dir}/evaluation.json', 'x', encoding='utf-8').write(json.dumps(evaluation, indent=1))
open(f'{out_dir}/parity_sample.json', 'x', encoding='utf-8').write(json.dumps(parity, separators=(',', ':')))
provenance = dict(createdAt=datetime.datetime.now(datetime.timezone.utc).isoformat(), dataset='UCI PhiUSIIL Phishing URL (dataset 967), CC BY 4.0; data/benchmarks/phiusiil_uci_967_manifest.json',
                  features='core/url/host_features.js (registrable domain only)', trainer='ml/training/train_host_model.py', seed=SEED, versions=dict(sklearn=sklearn.__version__, xgboost=xgb.__version__, numpy=np.__version__),
                  featuresSha256=hashlib.sha256(open(features_path, 'rb').read()).hexdigest(), modelSha256=hashlib.sha256(blob.encode()).hexdigest(),
                  limitations=['Registrable domain only: subdomains, paths and queries are judged by rules, not learned (the legitimate examples have almost none).', 'A well-known name can score high on its letters; official-domain reference data and the rules decide the category.', 'Labels are the dataset own labels, not re-adjudicated.'])
open(f'{out_dir}/provenance.json', 'x', encoding='utf-8').write(json.dumps(provenance, indent=1))
print(json.dumps(evaluation['test'], indent=None)[:1500])
print('model bytes', len(blob))
