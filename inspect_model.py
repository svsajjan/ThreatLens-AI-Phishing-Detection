import pickle
import numpy as np

# Load the model
with open('model/final_phishing_model.pkl', 'rb') as f:
    model = pickle.load(f)

# Print model info
print("Model type:", type(model).__name__)
print("Number of features expected:", model.n_features_in_)
print("Feature names:", model.feature_names_in_ if hasattr(model, 'feature_names_in_') else "Not available")
print("\nModel classes:", model.classes_)

# Try a dummy prediction with correct number of features
try:
    dummy_features = np.random.randn(1, model.n_features_in_)
    prediction = model.predict(dummy_features)
    print("\nDummy prediction successful!")
except Exception as e:
    print(f"\nError with dummy prediction: {e}")
