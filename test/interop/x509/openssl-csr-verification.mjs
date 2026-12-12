const CSR_VERIFY_OK = /^\s*Certificate request self-signature verify OK\s*$/mu;
const CSR_VERIFY_FAILURE = /^\s*Certificate request self-signature verify failure\s*$/mu;

/**
 * Require OpenSSL's CSR self-signature diagnostic, accounting for 3.0.13's
 * `-noout` zero exit status on verification failure.
 */
export function assertOpenSslCsrVerification(result, expectedSuccess, versionOutput) {
  if (result.error || !Number.isInteger(result.status) || result.status < 0 || result.signal !== null) {
    throw new Error("OpenSSL CSR verification could not complete normally");
  }

  const version = /^OpenSSL\s+(\d+\.\d+\.\d+)/u.exec(versionOutput ?? "")?.[1];
  if (!version) throw new Error("OpenSSL version output was not recognized");

  const output = `${result.stdout ?? ""}\n${result.stderr ?? ""}`;
  const reportedSuccess = CSR_VERIFY_OK.test(output);
  const reportedFailure = CSR_VERIFY_FAILURE.test(output);

  if (expectedSuccess) {
    if (result.status !== 0 || !reportedSuccess || reportedFailure) {
      throw new Error("OpenSSL did not report successful CSR signature verification");
    }
    return;
  }

  if (!reportedFailure || reportedSuccess || result.status < 0) {
    throw new Error("OpenSSL did not report the expected CSR signature failure");
  }
  if (result.status === 0 && version !== "3.0.13") {
    throw new Error(`OpenSSL ${version} returned zero for a failed CSR outside the verified legacy behavior`);
  }
  // OpenSSL 3.0.13 returns zero with -noout after printing the failure
  // diagnostic; OpenSSL 4.0.0 returns nonzero for the same verification result.
}
