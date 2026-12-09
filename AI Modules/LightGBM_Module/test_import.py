import sys
from pathlib import Path
MODULE_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(MODULE_ROOT))

print("Testing imports...")
try:
    from unified_data_loader import load_all_datasets, add_benign_rows
    print(" ✓ unified_data_loader")
except Exception as e:
    print(f" ✗ unified_data_loader: {e}")
    sys.exit(1)

try:
    from feature_engineering import build_feature_matrix, PPO_FEATURE_ORDER
    print(" ✓ feature_engineering")
    print(f"   PPO_FEATURE_ORDER: {PPO_FEATURE_ORDER}")
except Exception as e:
    print(f" ✗ feature_engineering: {e}")
    sys.exit(1)

print("\nAll imports OK!")
