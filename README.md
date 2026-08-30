# PE-feature-extractor
A branch of the WAGML machine learning detection engine, used to extract PE feature vectors of specific dimensions.
# process
pe_to_features.py — Original PE File → WAGML v3 1222-Dimensional Feature Vector
Converts .exe/.dll files into features equivalent to those extracted by the VT JSON extractor during training, using 100% pure pefile and numpy, without relying on any external C libraries.
# How to use
python
```python
  from pe_to_features import PEFeatureExtractor
  extractor = PEFeatureExtractor(dll_to_idx={...})
  feat = extractor.extract("malware.exe")  # → np.ndarray (1222,)
```
### or
bash
```bash
python pe_to_features.py xxx.exe -o xxx.npy
```
