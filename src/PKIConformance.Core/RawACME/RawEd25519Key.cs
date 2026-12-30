using System.Security.Cryptography;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace PKIConformance.Core.RawACME
{

    /// <summary>
    /// A key of Ed25519 (RFC 8032, section 5.1) - PureEdDSA, the octets signed as
    /// they are - for the JWS algorithm "EdDSA" (RFC 8037, section 3.1): the
    /// private key with its public one, or a public key alone, for verifying.
    /// </summary>
    /// <remarks>
    /// .NET has no Ed25519 of its own; the arithmetic is BouncyCastle's, which
    /// Hermod and Styx bring along. It is an <see cref="AsymmetricAlgorithm"/>
    /// so that <see cref="RawKey"/> and <see cref="RawJWK"/> take it as they take
    /// a key of .NET.
    /// </remarks>
    public sealed class RawEd25519Key : AsymmetricAlgorithm
    {

        #region Data

        private readonly Ed25519PrivateKeyParameters?  privateKey;
        private readonly Ed25519PublicKeyParameters    publicKey;

        #endregion

        #region Properties

        /// <summary>The public key, 32 octets (RFC 8032, section 5.1.5).</summary>
        public Byte[]   PublicKey
            => publicKey.GetEncoded();

        /// <summary>Whether it has its private key, and signs.</summary>
        public Boolean  HasPrivateKey
            => privateKey is not null;

        #endregion

        #region Constructor(s)

        private RawEd25519Key(Ed25519PrivateKeyParameters?  PrivateKey,
                              Ed25519PublicKeyParameters    PublicKey)
        {

            this.privateKey          = PrivateKey;
            this.publicKey           = PublicKey;

            this.KeySizeValue        = 256;
            this.LegalKeySizesValue  = [ new KeySizes(256, 256, 0) ];

        }

        #endregion


        #region (static) Generate() / FromPrivateKey(Octets) / FromPublicKey(Octets)

        /// <summary>A new key.</summary>
        public static RawEd25519Key Generate()
        {
            var key = new Ed25519PrivateKeyParameters(new SecureRandom());
            return new (key, key.GeneratePublicKey());
        }

        /// <summary>
        /// The key of the private key's 32 octets - the "d" of a JWK of RFC 8037,
        /// section 2.
        /// </summary>
        public static RawEd25519Key FromPrivateKey(Byte[] Octets)
        {

            if (Octets.Length != Ed25519PrivateKeyParameters.KeySize)
                throw new ArgumentException($"A private key of Ed25519 is {Ed25519PrivateKeyParameters.KeySize} octets, not {Octets.Length}.", nameof(Octets));

            var key = new Ed25519PrivateKeyParameters(Octets, 0);
            return new (key, key.GeneratePublicKey());

        }

        /// <summary>
        /// The public key of its 32 octets - the "x" of a JWK of RFC 8037,
        /// section 2 - for verifying alone.
        /// </summary>
        public static RawEd25519Key FromPublicKey(Byte[] Octets)
        {

            if (Octets.Length != Ed25519PublicKeyParameters.KeySize)
                throw new FormatException($"A public key of Ed25519 is {Ed25519PublicKeyParameters.KeySize} octets, not {Octets.Length}.");

            return new (null, new Ed25519PublicKeyParameters(Octets, 0));

        }

        #endregion

        #region Sign(Data) / Verify(Data, Signature)

        /// <summary>
        /// The signature of the octets, 64 octets (RFC 8032, section 5.1.6).
        /// </summary>
        public Byte[] Sign(Byte[] Data)
        {

            if (privateKey is null)
                throw new InvalidOperationException("A public key alone signs nothing.");

            var signer = new Ed25519Signer();
            signer.Init(true, privateKey);
            signer.BlockUpdate(Data, 0, Data.Length);

            return signer.GenerateSignature();

        }

        /// <summary>
        /// Whether the signature of the octets holds by the public key (RFC 8032,
        /// section 5.1.7).
        /// </summary>
        public Boolean Verify(Byte[] Data, Byte[] Signature)
        {

            if (Signature.Length != 64)
                return false;

            var verifier = new Ed25519Signer();
            verifier.Init(false, publicKey);
            verifier.BlockUpdate(Data, 0, Data.Length);

            return verifier.VerifySignature(Signature);

        }

        #endregion

    }

}
