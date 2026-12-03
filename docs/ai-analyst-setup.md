# AI analyst: setup and configuration

The analyst answers questions in the website's **Autonomous AI Investigation** tab. Trust Layer writes the facts; the model only words an interpretation, and each point is checked before it is shown. It cannot act on the browser or change evidence, hypotheses or assessments. Without a model, the investigation and deterministic answers work as before. The Chrome extension runs no AI.

## Local model (Ollama, no cost, nothing leaves the machine)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\start_with_analyst.ps1
```

Add `-Model qwen3.5:4b` for the other installed model: in the 30 November 2026 screening it answered more accurately and took longer (about 60 to 90 s) than `gemma3:4b` (about 20 to 90 s). The script sets `TRUSTLAYER_AI_PROVIDER=ollama` and `TRUSTLAYER_AI_MODEL` for that window only. Optional settings are listed at the top of `core/investigator/model_adapter.js`. The endpoint must be a loopback address.

## Hosted model (opt-in, may cost money)

Not tested against a real provider: no key was available. Only the request handling was tested with a stand-in.

Set `TRUSTLAYER_AI_PROVIDER=openai`, `TRUSTLAYER_AI_BASE_URL` (https, OpenAI-compatible), `TRUSTLAYER_AI_MODEL`, `TRUSTLAYER_AI_API_KEY` and `TRUSTLAYER_AI_EXTERNAL_CONSENT=1` in your own environment. Never commit the key.

- The investigation's facts, which include the site's host names, short page text and form labels, and your questions are sent to that provider.
- It is used only for questions you ask, never while an investigation runs.
- The website labels the model as external. Without every setting above, it stays off; there is no automatic fallback to it.

## Turning the analyst off

Remove `TRUSTLAYER_AI_PROVIDER` and restart the backend.

## Evaluating a local model

```powershell
node ml/evaluation/evaluate_analyst.mjs gemma3:4b full data/ai_evaluation/analyst_v2/full_gemma3_4b.json
```

It needs a saved fixture investigation in `data/investigator_reports`, records every raw reply, and unloads the model afterwards.
