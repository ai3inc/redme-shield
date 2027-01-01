package ai.redme.shield;

import java.util.Collections;
import java.util.List;

/** The answer of {@link Shield#signupRisk}. */
public final class SignupRisk {
    static final SignupRisk NONE = new SignupRisk("none", Collections.<String>emptyList());

    private final String level;
    private final List<String> reasons;

    SignupRisk(String level, List<String> reasons) {
        this.level = level;
        this.reasons = Collections.unmodifiableList(reasons);
    }

    /** "none", "review" or "high". */
    public String level() {
        return level;
    }

    /** Never null. */
    public List<String> reasons() {
        return reasons;
    }

    @Override
    public String toString() {
        return level + " " + reasons;
    }
}
