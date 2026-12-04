package com.yubico.webauthn;

import static com.yubico.internal.util.ExceptionUtil.assertTrue;

import com.yubico.webauthn.data.CollectedClientData;
import java.util.Optional;
import java.util.function.Predicate;
import lombok.experimental.UtilityClass;
import lombok.extern.slf4j.Slf4j;

@UtilityClass
@Slf4j
class CrossOriginValidator {

  static final Predicate<Optional<String>> DEFAULT_VERIFY_TOP_ORIGIN =
      topOrigin -> {
        log.warn(
            "Accepting a cross-origin ceremony without verifying the origin. "
                + "Configure verifyTopOrigin to enforce a policy.");
        return true;
      };

  static void validateCrossOrigin(
      CollectedClientData clientData, Predicate<Optional<String>> verifyTopOrigin) {
    if (clientData.getCrossOrigin().orElse(false) && !clientData.getTopOrigin().isPresent()) {
      verify(Optional.empty(), verifyTopOrigin);
    }
  }

  static void validateTopOrigin(
      CollectedClientData clientData, Predicate<Optional<String>> verifyTopOrigin) {
    Optional<String> topOrigin = clientData.getTopOrigin();
    if (topOrigin.isPresent()) {
      verify(topOrigin, verifyTopOrigin);
    }
  }

  private static void verify(
      Optional<String> topOrigin, Predicate<Optional<String>> verifyTopOrigin) {
    assertTrue(
        verifyTopOrigin.test(topOrigin),
        "Cross-origin ceremony rejected by verifyTopOrigin: %s",
        topOrigin.orElse("no top origin was provided"));
  }
}
