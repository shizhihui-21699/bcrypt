package at.favre.lib.crypto.bcrypt.cli;

import at.favre.lib.crypto.bcrypt.BCrypt;
import org.apache.tools.ant.types.Commandline;
import org.junit.Before;
import org.junit.Test;

import java.io.PrintStream;

import static junit.framework.TestCase.assertEquals;
import static org.mockito.Matchers.any;
import static org.mockito.Matchers.contains;
import static org.mockito.Mockito.*;

public class BcryptToolTest {
    private PrintStream out;
    private PrintStream err;

    private static final String VALID_COST_08_HASH = "$2a$08$hgaLWQl7PdKIkx9iQyoLkeuIqizWtPErpyC7aDBasi2Pav97wwW9G";
    private static final String FAKE_COST_31_HASH =
            "$2a$31$hgaLWQl7PdKIkx9iQyoLkeuIqizWtPErpyC7aDBasi2Pav97wwW9G";

    @Before
    public void setup() {
        out = mock(PrintStream.class);
        err = mock(PrintStream.class);
    }

    @Test
    public void testNullArgument() {
        assertEquals(2, BcryptTool.execute(null, out, err));
    }

    @Test
    public void testExecuteHash() {
        int exitCode = BcryptTool.execute(CLIParser.parse(Commandline.translateCommandline("\"mySecretPw\" -b 8 8e270d6129fd45f30a9b3fe44b4a8d9a")), out, err);
        verify(out).println("$2a$08$hgaLWQl7PdKIkx9iQyoLkeuIqizWtPErpyC7aDBasi2Pav97wwW9G");
        verify(err, never()).println(any(String.class));
        assertEquals(0, exitCode);
    }

    @Test
    public void testExecuteCheck() {
        int exitCode = BcryptTool.execute(CLIParser.parse(Commandline.translateCommandline("\"mySecretPw\" -c '" + VALID_COST_08_HASH + "'")), out, err);
        verify(out).println(any(String.class));
        verify(err, never()).println(any(String.class));
        assertEquals(0, exitCode);
    }

    @Test
    public void testCheckInvalidFormat() {
        assertEquals(3, BcryptTool.execute(CLIParser.parse(Commandline.translateCommandline("\"mySecretPw\" -c '$2$$08$hgaLWQl7PdKIkx9iQyoLkeuIqizWtPErpyC7aDBasi2Pav97wwW9G'")), out, err));
    }

    @Test
    public void testCheckDoesNotVerify() {
        assertEquals(1, BcryptTool.execute(CLIParser.parse(Commandline.translateCommandline("\"mySecretPw\" -c '$2a$07$hgaLWQl7PdKIkx9iQyoLkeuIqizWtPErpyC7aDBasi2Pav97wwW9G'")), out, err));
    }

    @Test
    public void testCheckRejectsHighCostHashByDefault() {
        long startNanos = System.nanoTime();
        int exitCode = BcryptTool.execute(
                CLIParser.parse(Commandline.translateCommandline("\"mySecretPw\" -c '" + FAKE_COST_31_HASH + "'")), out, err);
        long elapsedMillis = (System.nanoTime() - startNanos) / 1_000_000L;

        assertEquals(1, exitCode);
        verify(out, never()).println(any(String.class));
        verify(err).println(contains(String.valueOf(31)));
        org.junit.Assert.assertTrue("rejection must be immediate without computing bcrypt, took " + elapsedMillis + "ms",
                elapsedMillis < 100);
    }

    @Test
    public void testCheckRejectsHighCostHashWithExplicitLowerMaxCost() {
        int exitCode = BcryptTool.execute(
                CLIParser.parse(Commandline.translateCommandline("\"mySecretPw\" -c '" + FAKE_COST_31_HASH + "' -" + CLIParser.ARG_MAX_VERIFY_COST + " 12")), out, err);
        assertEquals(1, exitCode);
        verify(err).println(contains(String.valueOf(31)));
    }

    @Test
    public void testCheckWithinConfiguredMaxCostStillVerifies() {
        int exitCode = BcryptTool.execute(
                CLIParser.parse(Commandline.translateCommandline("\"mySecretPw\" -c '" + VALID_COST_08_HASH + "' -" + CLIParser.ARG_MAX_VERIFY_COST + " 8")), out, err);
        assertEquals(0, exitCode);
        verify(out).println("Hash verified.");
    }

    @Test
    public void testCheckHashCostAboveConfiguredMaxCostIsRejected() {
        // real, verifiable cost-8 hash rejected purely because the configured max is 6
        int exitCode = BcryptTool.execute(
                CLIParser.parse(Commandline.translateCommandline("\"mySecretPw\" -c '" + VALID_COST_08_HASH + "' -" + CLIParser.ARG_MAX_VERIFY_COST + " 6")), out, err);
        assertEquals(1, exitCode);
        verify(out, never()).println(any(String.class));
        verify(err).println(contains(String.valueOf(8)));
    }

    @Test
    public void testDefaultMaxCostConstantIsBelowGenerationMax() {
        org.junit.Assert.assertTrue(BCrypt.DEFAULT_VERIFYER_MAX_COST < BCrypt.MAX_COST);
    }
}

