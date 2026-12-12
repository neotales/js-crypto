import type { Recipient } from "age-encryption";
/** An age v1 SSH recipient parsed from one `authorized_keys` public-key line.
 * SSH identities, private-key parsing, passphrases and hybrid/PQ combinations
 * are deliberately outside this API.
 */
export declare class SshRecipient implements Recipient {
    #private;
    private constructor();
    /** Parse a bounded OpenSSH public recipient line. Only ssh-ed25519 and
     * ssh-rsa are accepted; RSA is limited to 2048–16384-bit moduli.
     */
    static parse(line: string): Promise<SshRecipient>;
    wrapFileKey(fileKey: Uint8Array): Promise<{
        args: string[];
        body: Uint8Array<ArrayBuffer>;
    }[]>;
}
