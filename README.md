# Phishing Website Detection - Machine Learning Project

⚠️ **Note**  
This is a machine learning practice project that detects phishing websites using various URL features and classification algorithms. Perfect for beginners learning data science, machine learning, and cybersecurity concepts.

## 🌟 Features

* Machine learning-based phishing website detection system
* Multiple datasets for training and testing (Benign, Online Valid, Legitimate, Phishing, URL Data)
* URL feature extraction for analysis
* Classification using XGBoost and other ML algorithms
* Python-based implementation with popular ML libraries
* Virtual environment setup for easy dependency management

## 🖥️ How to Use

1. Clone the repository:
```bash
   git clone https://github.com/yourusername/Phishing-Website-Detection.git
```

2. Open the folder:
```bash
   cd Phishing-Website-Detection-main
```

3. Create and activate virtual environment:
```bash
   python -m venv venv
   venv\Scripts\activate  # On Windows
   source venv/bin/activate  # On macOS/Linux
```

4. Install required dependencies:
```bash
   pip install -r requirements.txt
```

5. Run the application:
```bash
   python app.py
```

## 🎯 Learning Outcomes

* Understand machine learning classification techniques
* Learn feature engineering from URLs
* Practice data preprocessing and model training
* Work with multiple datasets for comprehensive analysis
* Implement XGBoost classifier for phishing detection
* Build a complete ML pipeline from data to prediction

## 💡 Project Structure

* **DataFiles/** - Contains training datasets (benign, phishing, legitimate URLs)
* **Phishing_detection_app/** - Main application code (Dart files)
* **venv/** - Python virtual environment
* **app.py** - Main Python application file
* **mlp_model.pkl** - Trained MLP model
* **requirements.txt** - Python dependencies
* **URLFeatureExtraction.py** - Feature extraction logic
* **XGBoostClassifier.pickle.dat** - Trained XGBoost model

## 📊 Datasets Included

1. **Benign_list_big_final.csv** - Legitimate website URLs
2. **online-valid.csv** - Validated online URLs
3. **legitimate.csv** - Known safe websites
4. **phishing.csv** - Known phishing websites
5. **urldata.csv** - Combined URL dataset

## 🔧 Technologies Used

* Python
* Machine Learning Libraries (scikit-learn, XGBoost)
* Pandas for data manipulation
* Pickle for model serialization
* Virtual Environment (venv)

## 📄 License

This project is for learning and educational purposes only. Use responsibly and ethically for cybersecurity awareness and research.
