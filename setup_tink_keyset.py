import os
import tink
from tink import daead
from tink import kms
from tink.integration import gcpkms

# Your GCP Project ID
PROJECT_ID = "developmentenv-464809"
KMS_KEY_URI = "gcp-kms://projects/developmentenv-464809/locations/global/keyRings/anz_encrypt/cryptoKeys/tink-daead-master-key"
ENCRYPTED_KEYSET_PATH = "encrypted_tink_daead_keyset.json"

def setup_tink_keyset():
    """
    Generates a new Tink DAEAD keyset, encrypts it with a GCP KMS master key,
    and saves the encrypted keyset to a file.
    """
    # 1. Register DAEAD primitives
    daead.register()

    # 2. Get the GCP KMS client.
    # The default credentials will be used (e.g., from `gcloud auth application-default login`)
    gcp_client = gcpkms.GcpKmsClient()

    # 3. Get the KmsAead object that uses the specified KMS master key.
    # This KMS Aead will be used to encrypt the Tink keyset.
    kms_aead = gcp_client.get_aead(KMS_KEY_URI)

    # 4. Generate a new DAEAD key and a new keyset around it.
    keyset_handle = tink.keyset_handle.KeysetHandle.generate_new(
        daead.DAEAD_AES_SIV_KEY_TEMPLATE
    )

    # 5. Encrypt the keyset with the KMS AEAD.
    encrypted_keyset = tink.keyset_handle.KeysetHandle.write_with_master_key(
        keyset_handle,
        tink.json_keyset_writer.JsonKeysetWriter(open(ENCRYPTED_KEYSET_PATH, 'wb')),
        kms_aead,
        KMS_KEY_URI.encode('utf-8') # Associated Data for the KMS AEAD
    )

    print(f"Successfully generated a new Tink DAEAD keyset and encrypted it with KMS.")
    print(f"Encrypted keyset saved to: {ENCRYPTED_KEYSET_PATH}")
    print(f"Please ensure '{KMS_KEY_URI}' exists in KMS and has been granted permissions to your service account.")
    print(f"Also, '{ENCRYPTED_KEYSET_PATH}' should be securely stored (e.g., in GCS) and its path configured in your application.")

if __name__ == "__main__":
    setup_tink_keyset()