// Error strings shown in the key-management UI.
export const messages = {
  en: {
    keyExpired: 'Your RSA key has expired. Upload a new one.',
    weakHash: 'Files hashed with MD5 cannot be verified.',
    curveUnsupported: 'ECDSA keys on this curve are not supported.',
  },
  de: {
    keyExpired: 'Ihr RSA-Schlüssel ist abgelaufen. Bitte laden Sie einen neuen hoch.',
    weakHash: 'Mit MD5 gehashte Dateien können nicht geprüft werden.',
    curveUnsupported: 'ECDSA-Schlüssel auf dieser Kurve werden nicht unterstützt.',
  },
  fr: {
    keyExpired: 'Votre clé RSA a expiré. Importez-en une nouvelle.',
    weakHash: 'Les fichiers hachés en MD5 ne peuvent pas être vérifiés.',
    curveUnsupported: 'Les clés ECDSA sur cette courbe ne sont pas prises en charge.',
  },
};

export function t(locale, key) {
  return (messages[locale] || messages.en)[key] || key;
}
