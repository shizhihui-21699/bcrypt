package at.favre.lib.crypto.bcrypt;

import at.favre.lib.bytes.Bytes;
import org.junit.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class VerifyerCostBoundsTest {

    private static final char[] PASSWORD = "mySecretPw1234_äöü".toCharArray();
    private static final byte[] PASSWORD_BYTES =
            new String(PASSWORD).getBytes(StandardCharsets.UTF_8);

    /**
     * A syntactically valid 60 char bcrypt hash body (22 radix64 salt + 31 radix64 hash chars); only
     * used with faked cost factors so no actual bcrypt computation is expected for the out-of-bounds
     * cases.
     */
    private static final String VALID_BODY = "If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i";

    private static String hashWithCost(int cost) {
        return String.format("$2a$%02d$%s", cost, VALID_BODY);
    }

    private static String hashWithMalformedCost(String costField) {
        return "$2a$" + costField + "$" + VALID_BODY;
    }

    private static byte[] hashBytes(int cost) {
        return hashWithCost(cost).getBytes(StandardCharsets.UTF_8);
    }

    private static void assertRejectedWithoutComputing(BCrypt.Result result, int expectedCost) {
        assertFalse("out-of-bounds hash must not verify", result.verified);
        assertTrue("hash format itself must be valid", result.validFormat);
        assertNotNull("an explicit reason must be provided", result.formatErrorMessage);
        assertTrue("reason must mention the cost factor, was: " + result.formatErrorMessage,
                result.formatErrorMessage.contains(String.valueOf(expectedCost)));
        assertNotNull(result.details);
        assertEquals(expectedCost, result.details.cost);
    }

    private static void assertReturnsImmediately(Runnable verifyCall) {
        long startNanos = System.nanoTime();
        verifyCall.run();
        long elapsedMillis = (System.nanoTime() - startNanos) / 1_000_000L;
        assertTrue("out-of-bounds hash must be rejected without running bcrypt, took " + elapsedMillis + "ms",
                elapsedMillis < 100);
    }

    // ---------- cost 4 and cost 12 must still verify normally ----------

    @Test
    public void testCost4AndCost12HashesVerifyWithDefaultVerifier() {
        for (int cost : new int[]{4, 12}) {
            byte[] hash = BCrypt.withDefaults().hash(cost, PASSWORD);

            BCrypt.Result result = BCrypt.verifyer().verify(PASSWORD, hash);
            assertTrue("cost " + cost + " should verify", result.verified);
            assertTrue(result.validFormat);
            assertEquals(cost, result.details.cost);
            assertEquals(null, result.formatErrorMessage);
        }
    }

    @Test
    public void testCost4AndCost12HashesVerifyWithCustomBounds() {
        BCrypt.Verifyer verifyer = BCrypt.verifyer(4, 12);
        for (int cost : new int[]{4, 12}) {
            byte[] hash = BCrypt.withDefaults().hash(cost, PASSWORD);
            assertTrue(verifyer.verify(PASSWORD, hash).verified);
        }
    }

    // ---------- cost 31 must be rejected by the default verifier ----------

    @Test
    public void testCost31RejectedByDefaultVerifierByteArray() {
        BCrypt.Result result = BCrypt.verifyer().verify(PASSWORD, hashBytes(31));
        assertRejectedWithoutComputing(result, 31);
    }

    @Test
    public void testCost31RejectedByDefaultVerifierCharArray() {
        BCrypt.Result result = BCrypt.verifyer().verify(PASSWORD, hashWithCost(31).toCharArray());
        assertRejectedWithoutComputing(result, 31);
    }

    @Test
    public void testCost31RejectedByDefaultVerifierCharSequence() {
        BCrypt.Result result = BCrypt.verifyer().verify(PASSWORD, hashWithCost(31));
        assertRejectedWithoutComputing(result, 31);
    }

    @Test
    public void testCost31RejectedByDefaultVerifierCharPwByteHash() {
        BCrypt.Result result = BCrypt.verifyer().verify(PASSWORD, hashBytes(31));
        assertRejectedWithoutComputing(result, 31);
    }

    @Test
    public void testCost31RejectedByStrictVerifier() {
        // strict version check runs first and passes (same version), cost check must still reject
        BCrypt.Result result = BCrypt.verifyer(BCrypt.Version.VERSION_2A)
                .verifyStrict(PASSWORD_BYTES, hashBytes(31));
        assertRejectedWithoutComputing(result, 31);
    }

    @Test
    public void testCost31RejectedByStrictVerifierChars() {
        BCrypt.Result result = BCrypt.verifyer(BCrypt.Version.VERSION_2A)
                .verifyStrict(PASSWORD, hashWithCost(31).toCharArray());
        assertRejectedWithoutComputing(result, 31);
    }

    @Test
    public void testCost31RejectedForRawOverloads() {
        byte[] salt = Bytes.random(16).array();
        byte[] rawHash = Bytes.random(23).array();

        BCrypt.Result result = BCrypt.verifyer().verify(PASSWORD_BYTES, 31, salt, rawHash);
        assertRejectedWithoutComputing(result, 31);

        BCrypt.HashData hashData = new BCrypt.HashData(31, BCrypt.Version.VERSION_2A, salt, rawHash);
        BCrypt.Result result2 = BCrypt.verifyer().verify(PASSWORD_BYTES, hashData);
        assertRejectedWithoutComputing(result2, 31);
    }

    @Test
    public void testCost31RejectionIsImmediateForEveryOverload() {
        final byte[] hashBytes = hashBytes(31);
        final char[] hashChars = hashWithCost(31).toCharArray();
        final String hashString = hashWithCost(31);
        final byte[] salt = Bytes.random(16).array();
        final byte[] rawHash = Bytes.random(23).array();
        final BCrypt.Verifyer defaultVerifyer = BCrypt.verifyer();
        final BCrypt.Verifyer strictVerifyer = BCrypt.verifyer(BCrypt.Version.VERSION_2A);

        assertReturnsImmediately(new Runnable() {
            @Override
            public void run() {
                defaultVerifyer.verify(PASSWORD, hashBytes);
            }
        });
        assertReturnsImmediately(new Runnable() {
            @Override
            public void run() {
                defaultVerifyer.verify(PASSWORD, hashChars);
            }
        });
        assertReturnsImmediately(new Runnable() {
            @Override
            public void run() {
                defaultVerifyer.verify(PASSWORD, hashString);
            }
        });
        assertReturnsImmediately(new Runnable() {
            @Override
            public void run() {
                strictVerifyer.verifyStrict(PASSWORD_BYTES, hashBytes);
            }
        });
        assertReturnsImmediately(new Runnable() {
            @Override
            public void run() {
                strictVerifyer.verifyStrict(PASSWORD, hashChars);
            }
        });
        assertReturnsImmediately(new Runnable() {
            @Override
            public void run() {
                defaultVerifyer.verify(PASSWORD_BYTES, 31, salt, rawHash);
            }
        });
    }

    // ---------- custom bounds ----------

    @Test
    public void testCustomBoundsRejectCostBelowMin() {
        BCrypt.Verifyer verifyer = BCrypt.verifyer(6, 10);
        BCrypt.Result result = verifyer.verify(PASSWORD, hashBytes(4));
        assertRejectedWithoutComputing(result, 4);
    }

    @Test
    public void testCustomBoundsRejectCostAboveMax() {
        BCrypt.Verifyer verifyer = BCrypt.verifyer(6, 10);
        BCrypt.Result result = verifyer.verify(PASSWORD, hashBytes(12));
        assertRejectedWithoutComputing(result, 12);
    }

    @Test
    public void testCustomBoundsAcceptInRangeCost() {
        BCrypt.Verifyer verifyer = BCrypt.verifyer(4, 12);
        byte[] hash = BCrypt.withDefaults().hash(6, PASSWORD);
        BCrypt.Result result = verifyer.verify(PASSWORD, hash);
        assertTrue(result.verified);
        assertEquals(6, result.details.cost);
    }

    @Test
    public void testRealCost12HashVerifiesWithDefaultBounds() {
        byte[] hash = BCrypt.withDefaults().hash(12, PASSWORD);
        BCrypt.Result result = BCrypt.verifyer().verify(PASSWORD, hash);
        assertTrue(result.verified);
        assertEquals(12, result.details.cost);
    }

    @Test
    public void testRealCost12HashRejectedByTighterBoundsEvenWithCorrectPassword() {
        final byte[] hash = BCrypt.withDefaults().hash(12, PASSWORD);
        final BCrypt.Verifyer verifyer = BCrypt.verifyer(4, 8);

        assertReturnsImmediately(new Runnable() {
            @Override
            public void run() {
                BCrypt.Result result = verifyer.verify(PASSWORD, hash);
                assertRejectedWithoutComputing(result, 12);
            }
        });
    }

    @Test
    public void testCustomBoundsApplyToEveryFactoryOverload() {
        byte[] hash = hashBytes(31);
        assertRejectedWithoutComputing(BCrypt.verifyer(4, 12).verify(PASSWORD, hash), 31);
        assertRejectedWithoutComputing(
                BCrypt.verifyer(BCrypt.Version.VERSION_2A, 4, 12).verify(PASSWORD, hash), 31);
        assertRejectedWithoutComputing(
                BCrypt.verifyer(BCrypt.Version.VERSION_2A, LongPasswordStrategies.strict(BCrypt.Version.VERSION_2A), 4, 12)
                        .verify(PASSWORD, hash), 31);
    }

    // ---------- construction time validation ----------

    @Test
    public void testConstructorRejectsIllegalBounds() {
        assertConstructorThrows(3, 12);
        assertConstructorThrows(4, 32);
        assertConstructorThrows(0, 10);
        assertConstructorThrows(12, 32);
        // upper bound lower than lower bound (e.g. configured below the hashing cost range) must fail fast
        assertConstructorThrows(12, 4);
        assertConstructorThrows(10, 9);
    }

    private void assertConstructorThrows(int minCost, int maxCost) {
        try {
            BCrypt.verifyer(minCost, maxCost);
            fail("expected IllegalArgumentException for bounds [" + minCost + ", " + maxCost + "]");
        } catch (IllegalArgumentException e) {
            assertNotNull(e.getMessage());
        }
        try {
            BCrypt.verifyer(BCrypt.Version.VERSION_2A, minCost, maxCost);
            fail("expected IllegalArgumentException for bounds [" + minCost + ", " + maxCost + "]");
        } catch (IllegalArgumentException e) {
            assertNotNull(e.getMessage());
        }
    }

    // ---------- malformed cost field ----------

    @Test
    public void testMalformedCostFieldReturnsInvalidFormatWithoutException() {
        String[] malformedCosts = new String[]{"xx", "3x", "ab", "a4", " 4"};
        for (String malformedCost : malformedCosts) {
            String malformedHash = hashWithMalformedCost(malformedCost);
            assertEquals("test hash must stay a well-formed 60 chars", 60, malformedHash.length());

            BCrypt.Result resultBytes = BCrypt.verifyer().verify(PASSWORD,
                    malformedHash.getBytes(StandardCharsets.UTF_8));
            assertFalse("cost field '" + malformedCost + "' must make format invalid", resultBytes.validFormat);
            assertFalse(resultBytes.verified);
            assertNotNull(resultBytes.formatErrorMessage);

            BCrypt.Result resultChars = BCrypt.verifyer().verify(PASSWORD, malformedHash.toCharArray());
            assertFalse(resultChars.validFormat);
            assertFalse(resultChars.verified);
            assertNotNull(resultChars.formatErrorMessage);
        }
    }

    @Test
    public void testMalformedCostFieldIsHandledByStrictVerifierToo() {
        String malformedHash = hashWithMalformedCost("xx");
        BCrypt.Result result = BCrypt.verifyer(BCrypt.Version.VERSION_2A)
                .verifyStrict(PASSWORD_BYTES, malformedHash.getBytes(StandardCharsets.UTF_8));
        assertFalse(result.validFormat);
        assertFalse(result.verified);
        assertNotNull(result.formatErrorMessage);
    }

    @Test
    public void testMalformedCostFieldReturnsImmediately() {
        final byte[] malformedHash = hashWithMalformedCost("xx").getBytes(StandardCharsets.UTF_8);
        assertReturnsImmediately(new Runnable() {
            @Override
            public void run() {
                BCrypt.verifyer().verify(PASSWORD, malformedHash);
            }
        });
    }
}
