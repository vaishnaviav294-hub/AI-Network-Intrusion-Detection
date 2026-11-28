# AI-Driven Network Intrusion Detection System

An AI-based Network Intrusion Detection System (NIDS) that uses machine learning to identify suspicious network activity, analyse live network traffic and display detection results through a Streamlit dashboard.

## Project Overview

This project focuses on detecting network intrusions using machine learning techniques. It uses the RoEduNet-SIMARGL2021 network flow dataset to train and evaluate different classification models.

The system identifies four traffic categories:
- Normal
- Port Scanning
- DoS
- Malware

An Extra Trees classifier is used for intrusion detection. The project also includes live traffic monitoring and a dashboard for displaying detection results.

## Features

- Network traffic preprocessing and analysis
- Training and comparison of multiple machine learning models
- Network intrusion classification
- Live network traffic monitoring
- Detection result logging
- Streamlit-based dashboard
- Model validation and performance reports

## Machine Learning Models

The project evaluates multiple machine learning algorithms, including:

- Random Forest
- Extra Trees
- Bagging Classifier
- K-Nearest Neighbors (KNN)
- Support Vector Machine (SVM)
- Multi-Layer Perceptron (MLP)

The Extra Trees classifier achieved an F1-score of approximately 99.96% during model evaluation.

## Dataset

**RoEduNet-SIMARGL2021**

The dataset contains approximately six million network flow records used for training, testing and evaluating the intrusion detection models.

The original dataset files are not included in this repository because of their large size.

## Technologies Used

- Python
- Scikit-learn
- Pandas
- NumPy
- Jupyter Notebook
- Streamlit
- Network traffic analysis tools
- Git and GitHub

## Project Structure

```text
AI-Network-Intrusion-Detection/
│
├── notebooks/
│   ├── network_intrusion_detection.ipynb
│   ├── live_detector.py
│   ├── app.py
│   ├── final_features.pkl
│   ├── final_scaler.pkl
│   └── model_validation_report.csv
│
├── data/
│
├── models/
│
├── results/
│
├── .gitignore
└── README.md
```

Note: Large datasets and trained model files are maintained separately and are not included in the GitHub repository.

## Team Members

- Vaishnavi A V
- Akila T B
- Helna M A

## Project Status

Completed