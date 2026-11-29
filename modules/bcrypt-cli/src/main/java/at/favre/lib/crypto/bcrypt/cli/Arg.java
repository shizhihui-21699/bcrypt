package at.favre.lib.crypto.bcrypt.cli;

import at.favre.lib.crypto.bcrypt.BCrypt;

import java.util.Arrays;
import java.util.Objects;

/**
 * The model for the passed arguments
 */
public class Arg {
    //CHECKSTYLE:OFF -- I do want a concise class with only public access
    public char[] password;
    public String checkBcryptHash;
    public byte[] salt;
    public int costFactor;
    public int maxVerifyCost;

    Arg() {
    }

    Arg(char[] password, String checkBcryptHash) {
        this(password, checkBcryptHash, null, 0, BCrypt.DEFAULT_VERIFYER_MAX_COST);
    }


    Arg(char[] password, byte[] salt, int costFactor) {
        this(password, null, salt, costFactor, BCrypt.DEFAULT_VERIFYER_MAX_COST);
    }

    Arg(char[] password, String checkBcryptHash, byte[] salt, int costFactor, int maxVerifyCost) {
        this.password = password;
        this.checkBcryptHash = checkBcryptHash;
        this.salt = salt;
        this.costFactor = costFactor;
        this.maxVerifyCost = maxVerifyCost;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        Arg arg = (Arg) o;
        return costFactor == arg.costFactor &&
                maxVerifyCost == arg.maxVerifyCost &&
                Arrays.equals(password, arg.password) &&
                Objects.equals(checkBcryptHash, arg.checkBcryptHash) &&
                Arrays.equals(salt, arg.salt);
    }

    @Override
    public int hashCode() {

        int result = Objects.hash(checkBcryptHash, costFactor, maxVerifyCost);
        result = 31 * result + Arrays.hashCode(password);
        result = 31 * result + Arrays.hashCode(salt);
        return result;
    }

    @Override
    public String toString() {
        return "Arg{" +
                "password=" + Arrays.toString(password) +
                ", checkBcryptHash='" + checkBcryptHash + '\'' +
                ", salt=" + Arrays.toString(salt) +
                ", costFactor=" + costFactor +
                ", maxVerifyCost=" + maxVerifyCost +
                '}';
    }


    //CHECKSTYLE:ON
}
