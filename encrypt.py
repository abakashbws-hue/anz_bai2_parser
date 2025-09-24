import base64
from google.cloud import kms
import tink
from tink import daead
from tink.integration import gcpkms
import os # Added for GCS integration

kms_client = kms.KeyManagementServiceClient()

# --- Tink-specific setup ---
TINK_ENCRYPTED_KEYSET_PATH = "encrypted_tink_daead_keyset.json"
# The URI of the KMS key that encrypted the Tink keyset
TINK_KMS_KEY_URI = "gcp-kms://projects/developmentenv-464809/locations/global/keyRings/anz_encrypt/cryptoKeys/tink-daead-master-key"

# Initialize Tink DAEAD only once
daead.register()
tink_gcp_client = gcpkms.GcpKmsClient()
tink_kms_aead = tink_gcp_client.get_aead(TINK_KMS_KEY_URI)

# Function to load the encrypted Tink keyset
def load_tink_keyset(keyset_path: str, kms_aead_obj) -> daead.Daead:
    """Loads the encrypted Tink keyset from path and returns a DAEAD primitive."""
    # Check if the keyset path is a GCS path
    if keyset_path.startswith("gs://"):
        bucket_name, blob_name = keyset_path[len("gs://"):].split("/", 1)
        storage_client = kms.KeyManagementServiceClient()
        storage_client = storage.Client(project="developmentenv-464809")
        bucket = storage_client.bucket(bucket_name)
        blob = bucket.blob(blob_name)
        keyset_bytes = blob.download_as_bytes()
        keyset_reader = tink.BinaryKeysetReader(keyset_bytes)
    else:
        # Assume it's a local file path
        keyset_reader = tink.json_keyset_reader.JsonKeysetReader(open(keyset_path, 'rb'))

    keyset_handle = tink.keyset_handle.KeysetHandle.read_with_master_key(
        keyset_reader,
        kms_aead_obj,
        TINK_KMS_KEY_URI.encode('utf-8')
    )
    return keyset_handle.primitive(daead.Daead)

# Load the DAEAD primitive once when the module is imported
try:
    daead_primitive = load_tink_keyset(TINK_ENCRYPTED_KEYSET_PATH, tink_kms_aead)
except tink.TinkError as e:
    print(f"Error loading Tink keyset: {e}")
    print("Please ensure you've run setup_tink_keyset.py and the keyset path is correct.")
    # Exit or handle error gracefully if keyset loading is critical
    daead_primitive = None # Set to None to indicate failure


def find_key_for_customer(project_id: str, location: str, key_ring: str, customer_id: str) -> str:
    parent = f"projects/{project_id}/locations/{location}/keyRings/{key_ring}"
    keys = kms_client.list_crypto_keys(request={"parent": parent})
    for key in keys:
        labels = key.labels or {}
        if labels.get("customer_id") == customer_id:
            return key.name
    raise ValueError(f"No CMEK found with label customer_id={customer_id}")

# This is the original probabilistic KMS encryption, renamed for clarity
def encrypt_value_probabilistic_kms(project_id: str, location: str, key_ring: str, customer_id: str, plaintext: str) -> dict:
    if plaintext is None:
        return {"ciphertext": None, "key_name": None}
    key_name = find_key_for_customer(project_id, location, key_ring, customer_id)
    response = kms_client.encrypt(
        request={
            "name": key_name,
            "plaintext": plaintext.encode("utf-8")
        }
    )
    return {
        "ciphertext": base64.b64encode(response.ciphertext).decode("utf-8"),
        "key_name": key_name # Return key name so you can decrypt later
    }

# New function for deterministic encryption using Tink
def encrypt_value_deterministic_tink(plaintext: str, associated_data: str) -> dict:
    """
    Encrypts a plaintext deterministically using Tink DAEAD.
    associated_data is optional but recommended to bind the ciphertext to a context (e.g., customer_id).
    """
    if daead_primitive is None:
        raise RuntimeError("Tink DAEAD primitive not loaded. Cannot perform encryption.")
    if plaintext is None:
        return {"ciphertext": None}

    try:
        ciphertext = daead_primitive.encrypt_deterministically(
            plaintext.encode("utf-8"),
            associated_data.encode("utf-8") if associated_data else b''
        )
        return {
            "ciphertext": base64.b64encode(ciphertext).decode("utf-8")
        }
    except tink.TinkError as e:
        raise RuntimeError(f"Tink deterministic encryption failed: {e}")


def encrypt_row(project_id: str, location: str, key_ring: str, row: dict, sensitive_fields: list) -> dict:
    customer_id = row.get("customer_id")
    if not customer_id:
        raise ValueError("Row missing 'customer_id' for encryption.")

    encrypted_row = row.copy()
    # For Tink DAEAD, customer_id can be part of associated data, not removed from row if needed elsewhere.
    # encrypted_row.pop("customer_id", None) # Keep customer_id if it's used as associated_data

    # We will use customer_id as associated data for deterministic encryption.
    # This helps bind the ciphertext to a specific customer, preventing cross-customer data reuse.
    tink_associated_data = customer_id

    for field in sensitive_fields:
        if field in row and row[field] is not None:
            # Encrypt deterministically using Tink DAEAD
            encrypted_value = encrypt_value_deterministic_tink(
                str(row[field]), tink_associated_data
            )
            encrypted_row[field] = encrypted_value["ciphertext"]
        # else: field is not in row or is None, keep it as is or set to None as per desired schema behavior
        # encrypted_row[field] = None # Explicitly set to None if field is missing/None and you want it in output

    # For any fields that need probabilistic encryption, you could call:
    # probabilistic_field_value = encrypt_value_probabilistic_kms(...)
    # For this request, we assume all sensitive fields will use deterministic Tink.

    return encrypted_row

# --- Decryption Example (for completeness, not directly used in your main.py load flow) ---
def decrypt_value_deterministic_tink(ciphertext_b64: str, associated_data: str) -> str:
    """
    Decrypts a Tink DAEAD ciphertext.
    """
    if daead_primitive is None:
        raise RuntimeError("Tink DAEAD primitive not loaded. Cannot perform decryption.")
    if ciphertext_b64 is None:
        return None

    try:
        ciphertext = base64.b64decode(ciphertext_b64)
        plaintext = daead_primitive.decrypt_deterministically(
            ciphertext,
            associated_data.encode("utf-8") if associated_data else b''
        )
        return plaintext.decode("utf-8")
    except tink.TinkError as e:
        raise RuntimeError(f"Tink deterministic decryption failed: {e}")