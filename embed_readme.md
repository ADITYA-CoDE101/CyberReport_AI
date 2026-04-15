---
license: cc0-1.0
task_categories:
- text-generation
- question-answering
language:
- en
tags:
- cybersecurity
- nist
- compliance
- security-controls
- zero-trust
- privacy
size_categories:
- 100K<n<1M
---

# NIST Cybersecurity Training Dataset v1.1

**The largest open-source NIST cybersecurity training dataset for fine-tuning LLMs**

## Version 1.1 Highlights

**What's New in v1.1**:
- ✅ Added **CSWP (Cybersecurity White Papers)** series - 23 new documents
- ✅ Fixed **6,150 broken DOI links** via format normalization
- ✅ Removed **202 malformed DOIs** (double URL prefixes)
- ✅ Validated and fixed **124,946 total links**
- ✅ Cataloged **72,698 broken links** for future recovery
- ✅ **0 broken link markers** remaining in training data
- ✅ Increased from **523,706** to **530,912 examples** (+7,206)

## Dataset Overview

This dataset contains structured training data extracted from **596 NIST publications** including:
- **FIPS** (Federal Information Processing Standards)
- **SP** (Special Publications) - 800 & 1800 series
- **IR** (Interagency/Internal Reports)
- **CSWP** (Cybersecurity White Papers) ✨ NEW in v1.1

### Statistics (v1.1)

- **Total Examples**: 530,912
- **Training Split**: 424,729 examples (80%)
- **Validation Split**: 106,183 examples (20%)
- **Documents Processed**: 596 NIST publications
- **Working DOI Links**: 22,252
- **Working External URLs**: 39,228
- **Average Content Length**: 539 characters
- **Median Content Length**: 298 characters

### Example Distribution

| Type | Count | Description |
|------|-------|-------------|
| Sections | 263,252 | Document sections with contextual content |
| Semantic Chunks | 136,320 | Semantically coherent text chunks |
| Controls | 88,126 | Security control descriptions (SP 800-53) |
| Definitions | 43,214 | Technical term definitions |

## What's Included

### Core Training Data

- **train.jsonl** - 424,729 examples for training
- **valid.jsonl** - 106,183 examples for validation

Each example contains:
```json
{
  "messages": [
    {"role": "system", "content": "You are a cybersecurity expert..."},
    {"role": "user", "content": "What is Zero Trust Architecture?"},
    {"role": "assistant", "content": "According to NIST SP 800-207..."}
  ],
  "metadata": {
    "source": "NIST SP 800-207",
    "type": "section",
    "chunk_id": 0
  }
}
```

### Vector Embeddings (Optional)

- **train_embeddings.parquet** - 1536-dim embeddings for all training examples
- **valid_embeddings.parquet** - 1536-dim embeddings for validation
- **train_index.faiss** - FAISS index for similarity search
- **valid_index.faiss** - FAISS index for validation set

Generated using OpenAI `text-embedding-3-small` for RAG applications.

## v1.1 Quality Improvements

### Link Validation & Cleanup

**Broken Links Cataloged** (for future recovery):
- **Broken DOIs**: 10,822 (814 unique)
- **Broken URLs**: 61,876 (6,837 unique)
- **Total Examples Affected**: 33,105 (6.2% of dataset)

All broken links have been:
1. ✅ Cataloged with context for future recovery
2. ✅ Removed from training data (no `[BROKEN-DOI:]` or `[BROKEN-URL:]` markers)
3. ✅ Documented in `broken_links_catalog.json` (available in source repo)

**Link Fixes Applied**:
- Fixed 6,150 DOI format variations (NIST.SP ↔ NIST-SP)
- Removed 202 malformed DOI double prefixes
- Validated 124,946 total links
- 0 malformed DOIs remaining

### New Document Series: CSWP

Added 23 Cybersecurity White Papers including:
- NIST Cybersecurity Framework (CSF) 2.0
- Planning for Zero Trust Architecture
- Post-Quantum Cryptography guidance
- IoT Cybersecurity Labeling criteria
- Privacy Framework v1.0
- Cyber Supply Chain Risk Management case studies

## Use Cases

1. **Fine-tune LLMs** for NIST cybersecurity expertise
2. **RAG applications** with validated embeddings
3. **Chatbots** for compliance and security guidance
4. **Question answering** about NIST standards
5. **Automated compliance** checking tools

## Data Format

**JSONL Chat Format** (compatible with OpenAI, Anthropic, MLX):
```python
import json

with open('train.jsonl', 'r') as f:
    for line in f:
        example = json.loads(line)
        messages = example['messages']
        metadata = example['metadata']
        # Use for fine-tuning
```

## Training Example

**Fine-tuning with MLX (Apple Silicon)**:
```bash
python -m mlx_lm.lora \
    --model mlx-community/Qwen2.5-Coder-7B-Instruct-4bit \
    --train \
    --data . \
    --iters 1000 \
    --batch-size 4 \
    --adapter-path nist-lora
```

**Training with Transformers**:
```python
from datasets import load_dataset
from transformers import AutoModelForCausalLM, AutoTokenizer

dataset = load_dataset("ethanolivertroy/nist-cybersecurity-training")
model = AutoModelForCausalLM.from_pretrained("Qwen/Qwen2.5-Coder-7B-Instruct")
# Fine-tune with your preferred trainer
```

## Known Limitations (v1.1)

1. **Broken Links**: 72,698 links could not be validated (cataloged for future recovery)
2. **Document Coverage**: NIST continuously publishes new documents
3. **Link Freshness**: External references may become outdated over time
4. **Chunking**: Some long documents may have context boundaries in chunks

See `broken_links_catalog.json` in the source repository for detailed broken link tracking.

## Changelog

### v1.1 (2025-10-21)
- Added CSWP (Cybersecurity White Papers) series: 23 documents
- Fixed 6,150 broken DOI links via format normalization
- Removed 202 malformed DOIs (double URL prefixes)
- Cataloged 72,698 broken links for future recovery
- Increased dataset from 523,706 to 530,912 examples (+7,206)
- Improved link validation: 124,946 total links processed
- Clean dataset: 0 broken link markers remaining

### v1.0 (2025-10-15)
- Initial release with 523,706 training examples
- 568 NIST documents extracted (FIPS, SP, IR series)
- Published largest NIST cybersecurity dataset on Hugging Face

## Source Code

Full pipeline and scripts: [GitHub Repository](https://github.com/ethanolivertroy/nist-tuned-model)

## Citation

```bibtex
@misc{nist-cybersecurity-training-v1.1,
  title={NIST Cybersecurity Training Dataset},
  author={Troy, Ethan Oliver},
  year={2025},
  version={1.1},
  url={https://huggingface.co/datasets/ethanolivertroy/nist-cybersecurity-training}
}
```

## License

CC0 1.0 Universal (Public Domain)

All NIST publications are in the public domain.

## Acknowledgments

- NIST Computer Security Resource Center (CSRC)
- Docling PDF extraction framework
- MLX framework for Apple Silicon training
- OpenAI for embedding generation API

---

**Last Updated**: 2025-10-21
**Dataset Version**: 1.1
**Total Examples**: 530,912
**Documents**: 596 NIST publications
