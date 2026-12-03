# Trains and compares URL (host + path) phishing models on the exported features.
#   python ml/training/train_url_model_v4.py <features_dir> <output_dir>
# Candidates: logistic regression on hashed n-grams; XGBoost on numeric features; XGBoost on numeric features plus the
# out-of-fold n-gram score; the mean of the n-gram and stacked models. The choice, calibration and thresholds come from
# the VALIDATION domains only. The three test sets are reported once and never used to choose anything.
import json, sys, os, hashlib, datetime
import numpy as np
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score, average_precision_score, brier_score_loss, log_loss
import sklearn, xgboost as xgb

BUCKETS = 1 << 19
SEED = 20261201
features_dir, out_dir = sys.argv[1], sys.argv[2]

y, split, fold, lengths, numeric = [], [], [], [], []
with open(f'{features_dir}/rows.jsonl', encoding='utf-8') as handle:
    for line in handle:
        r = json.loads(line)
        y.append(r['y']); split.append(r['s']); fold.append(r['f']); lengths.append(r['k']); numeric.append(r['n'])
y = np.array(y, dtype=np.int8); split = np.array(split); fold = np.array(fold, dtype=np.int8); num = np.array(numeric, dtype=np.float32); del numeric
lengths = np.array(lengths, dtype=np.int64)
indices = np.fromfile(f'{features_dir}/grams.bin', dtype=np.int32)
indptr = np.concatenate([[0], np.cumsum(lengths)])
assert indptr[-1] == len(indices)
values = np.repeat((1.0 / np.sqrt(np.maximum(1, lengths))).astype(np.float32), lengths)
grams = csr_matrix((values, indices, indptr), shape=(len(y), BUCKETS))
tr, va = split == 'train', split == 'validation'
tests = {name.split(':', 1)[1]: split == name for name in sorted(set(split.tolist())) if name.startswith('test:')}
print('rows', len(y), 'train', int(tr.sum()), 'validation', int(va.sum()), {k: int(v.sum()) for k, v in tests.items()}, 'phishing share train', round(float(y[tr].mean()), 4), flush=True)

def metrics(truth, prob, threshold):
    pred = prob >= threshold
    tp = int(((truth == 1) & pred).sum()); fp = int(((truth == 0) & pred).sum()); tn = int(((truth == 0) & ~pred).sum()); fn = int(((truth == 1) & ~pred).sum())
    prec = tp / max(1, tp + fp); rec = tp / max(1, tp + fn); spec = tn / max(1, tn + fp); nprec = tn / max(1, tn + fn)
    f1 = 2 * prec * rec / max(1e-9, prec + rec); nf1 = 2 * nprec * spec / max(1e-9, nprec + spec)
    return dict(threshold=round(float(threshold), 4), accuracy=round((tp + tn) / len(truth), 4), precision=round(prec, 4), phishingRecall=round(rec, 4), legitimateRecall=round(spec, 4),
                macroF1=round((f1 + nf1) / 2, 4), falsePositiveRate=round(fp / max(1, fp + tn), 4), falseNegativeRate=round(fn / max(1, fn + tp), 4), confusion=dict(tp=tp, fp=fp, tn=tn, fn=fn))

def threshold_for_fpr(prob, truth, fpr):
    return float(np.quantile(prob[truth == 0], 1 - fpr))

def fit_grams(mask):
    return LogisticRegression(max_iter=100, C=8.0, solver='liblinear').fit(grams[mask], y[mask])

gram_model = fit_grams(tr)
p_gram = gram_model.predict_proba(grams)[:, 1].astype(np.float32)
print('n-gram model fitted', flush=True)
oof = p_gram.copy()
for k in range(5):
    part = tr & (fold == k)
    oof[part] = fit_grams(tr & (fold != k)).predict_proba(grams[part])[:, 1]
    print('fold', k, flush=True)

params = dict(objective='binary:logistic', eval_metric='logloss', max_depth=7, eta=0.08, subsample=0.85, colsample_bytree=0.85, min_child_weight=6, reg_lambda=3.0, seed=SEED, nthread=8, tree_method='hist')
def boost(x_fit, x_all):
    booster = xgb.train(params, xgb.DMatrix(x_fit[tr], label=y[tr]), num_boost_round=500, evals=[(xgb.DMatrix(x_fit[va], label=y[va]), 'v')], early_stopping_rounds=30, verbose_eval=False)
    booster = booster[:booster.best_iteration + 1]
    return booster, booster.predict(xgb.DMatrix(x_all))

_, p_numeric = boost(num, num)
stack_fit = np.column_stack([num, oof]).astype(np.float32); stack_all = np.column_stack([num, p_gram]).astype(np.float32)
stack_model, _ = boost(stack_fit, stack_fit)
p_stack = stack_model.predict(xgb.DMatrix(stack_all))
candidates = {'logistic_ngram': p_gram, 'xgboost_numeric': p_numeric, 'xgboost_numeric_plus_ngram': p_stack, 'mean_of_ngram_and_stacked': (p_gram + p_stack) / 2}
comparison = {}
for name, prob in candidates.items():
    comparison[name] = dict(validationLogLoss=round(float(log_loss(y[va], np.clip(prob[va], 1e-7, 1 - 1e-7))), 4), validationAuc=round(float(roc_auc_score(y[va], prob[va])), 4),
                            validationRecallAtFpr1=metrics(y[va], prob[va], threshold_for_fpr(prob[va], y[va], 0.01))['phishingRecall'],
                            validationRecallAtFpr5=metrics(y[va], prob[va], threshold_for_fpr(prob[va], y[va], 0.05))['phishingRecall'])
    print(name, comparison[name], flush=True)
exportable = ['logistic_ngram', 'xgboost_numeric_plus_ngram', 'mean_of_ngram_and_stacked']
chosen = min(exportable, key=lambda n: comparison[n]['validationLogLoss'])
print('chosen on validation:', chosen)

def logit(p): p = np.clip(p, 1e-7, 1 - 1e-7); return np.log(p / (1 - p))
platt = LogisticRegression(C=1e6, max_iter=200).fit(logit(candidates[chosen][va]).reshape(-1, 1), y[va])
a, b = float(platt.coef_[0][0]), float(platt.intercept_[0])
cal = 1 / (1 + np.exp(-(a * logit(candidates[chosen]) + b)))
high = threshold_for_fpr(cal[va], y[va], 0.005); elevated = threshold_for_fpr(cal[va], y[va], 0.04)

def report(mask):
    truth, prob = y[mask], cal[mask]
    total, table = 0.0, []
    for i in range(10):
        m = (prob >= i / 10) & ((prob < (i + 1) / 10) | (i == 9))
        if m.sum():
            total += m.mean() * abs(prob[m].mean() - truth[m].mean())
            table.append(dict(bin=f'{i / 10:.1f}-{(i + 1) / 10:.1f}', n=int(m.sum()), meanPredicted=round(float(prob[m].mean()), 4), observedPhishing=round(float(truth[m].mean()), 4)))
    points = [dict(fpr=f, **{k: v for k, v in metrics(truth, prob, threshold_for_fpr(prob, truth, f)).items() if k in ('phishingRecall', 'precision')}) for f in (0.005, 0.01, 0.02, 0.05, 0.1)]
    return dict(rows=int(mask.sum()), phishing=int(truth.sum()), legitimate=int((truth == 0).sum()), atHalf=metrics(truth, prob, 0.5), atElevated=metrics(truth, prob, elevated), atHigh=metrics(truth, prob, high),
                rocAuc=round(float(roc_auc_score(truth, prob)), 4), averagePrecision=round(float(average_precision_score(truth, prob)), 4), brier=round(float(brier_score_loss(truth, prob)), 4),
                expectedCalibrationError=round(float(total), 4), precisionRecallByFpr=points, calibration=table)

evaluation = dict(split='registrable-domain-disjoint between training, validation and every test set', trainRows=int(tr.sum()), validationRows=int(va.sum()), candidateComparisonOnValidation=comparison, chosen=chosen,
                  thresholds=dict(high=high, elevated=elevated), tests={name: report(mask) for name, mask in tests.items()})

model = dict(name='trustlayer-url-model', version='4.0.0', kind=chosen, buckets=BUCKETS, calibration=dict(slope=a, intercept=b), thresholds=dict(high=high, elevated=elevated))
w = gram_model.coef_[0]
keep = np.nonzero(np.abs(w) > 0.02)[0]
model['ngram'] = dict(intercept=float(gram_model.intercept_[0]), indices=keep.tolist(), weights=[round(float(v), 3) for v in w[keep]])
if chosen != 'logistic_ngram':
    cfg = json.loads(stack_model.save_config())
    base = float(str(cfg['learner']['learner_model_param']['base_score']).strip('[]'))
    model['trees'] = [json.loads(t) for t in stack_model.get_dump(dump_format='json')]; model['baseMargin'] = float(np.log(base / (1 - base)))

# Parity sample: the JavaScript inference must reproduce these probabilities (with the pruned, rounded weights).
pruned = np.zeros(BUCKETS); pruned[keep] = np.round(w[keep], 3)
sample = np.where(tests['phreshphish'])[0][::97][:200]
g = 1 / (1 + np.exp(-(grams[sample] @ pruned + float(gram_model.intercept_[0]))))
if chosen == 'logistic_ngram': raw = g
else:
    s = stack_model.predict(xgb.DMatrix(np.column_stack([num[sample], g]).astype(np.float32)))
    raw = s if chosen == 'xgboost_numeric_plus_ngram' else (g + s) / 2
expected = 1 / (1 + np.exp(-(a * logit(raw) + b)))
parity = [dict(n=[float(v) for v in num[i]], g=indices[indptr[i]:indptr[i + 1]].tolist(), p=round(float(p), 5)) for i, p in zip(sample, expected)]
# The effect of pruning on the headline numbers is measured, not assumed.
all_g = 1 / (1 + np.exp(-(grams @ pruned + float(gram_model.intercept_[0]))))
if chosen == 'logistic_ngram': shipped_raw = all_g
else:
    s = stack_model.predict(xgb.DMatrix(np.column_stack([num, all_g]).astype(np.float32)))
    shipped_raw = s if chosen == 'xgboost_numeric_plus_ngram' else (all_g + s) / 2
shipped = 1 / (1 + np.exp(-(a * logit(shipped_raw) + b)))
evaluation['shippedModel'] = {name: dict(atHalf=metrics(y[mask], shipped[mask], 0.5), atElevated=metrics(y[mask], shipped[mask], elevated), atHigh=metrics(y[mask], shipped[mask], high),
                                         rocAuc=round(float(roc_auc_score(y[mask], shipped[mask])), 4)) for name, mask in tests.items()}

os.makedirs(out_dir, exist_ok=True)
blob = json.dumps(model, separators=(',', ':'))
open(f'{out_dir}/model.json', 'x', encoding='utf-8').write(blob)
open(f'{out_dir}/evaluation.json', 'x', encoding='utf-8').write(json.dumps(evaluation, indent=1))
open(f'{out_dir}/parity_sample.json', 'x', encoding='utf-8').write(json.dumps(parity, separators=(',', ':')))
provenance = dict(createdAt=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  datasets=['PhreshPhish URL, label and date columns (huggingface.co/datasets/phreshphish/phreshphish), CC BY 4.0, anti-phishing research: Dalton et al. 2025, arXiv 2507.10854',
                            'UCI PhiUSIIL Phishing URL (dataset 967), CC BY 4.0: training domains only',
                            'Mendeley Web page phishing detection c2gw7fy2j4 v3 (Hannousse & Yahiouche), CC BY 4.0: test only'],
                  features='core/url/url_model_features.js (host and path; no scheme, www or query)', exporter='ml/training/export_url_features.js', trainer='ml/training/train_url_model_v4.py', seed=SEED,
                  counts=json.load(open(f'{features_dir}/counts.json')), versions=dict(sklearn=sklearn.__version__, xgboost=xgb.__version__, numpy=np.__version__), modelSha256=hashlib.sha256(blob.encode()).hexdigest(),
                  limitations=['Reads the host and path only; query strings are judged by written rules.', 'Labels are the datasets own labels, not re-adjudicated.',
                               'Phishing campaigns change; later URLs than late 2025 were not tested.'])
open(f'{out_dir}/provenance.json', 'x', encoding='utf-8').write(json.dumps(provenance, indent=1))
for name, r in evaluation['tests'].items():
    print(name, 'rows', r['rows'], 'auc', r['rocAuc'], 'half', r['atHalf'], '\n  elevated', r['atElevated'], '\n  high', r['atHigh'], flush=True)
print('shipped', json.dumps(evaluation['shippedModel'])[:900])
print('model bytes', len(blob))
