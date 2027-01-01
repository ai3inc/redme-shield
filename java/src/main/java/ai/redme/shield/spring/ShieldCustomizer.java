package ai.redme.shield.spring;

import ai.redme.shield.ShieldOptions;

/** A bean of this type changes the settings of the engine before it is made. */
public interface ShieldCustomizer {
    /** The options as read from the environment and the properties of the application. */
    void customize(ShieldOptions options);
}
