from cryptography.hazmat.primitives.asymmetric import dh

parameters = dh.generate_parameters(generator=2, key_size=1024)  # Μικρό modulus (< 2048 bits)