"""Train and verify the Phase III/IV AI/ML Sensitivity & Category Classifier."""

import json
from ml_classifier import train_and_save_models

if __name__ == "__main__":
    result = train_and_save_models()
    print(json.dumps(result, indent=2))
