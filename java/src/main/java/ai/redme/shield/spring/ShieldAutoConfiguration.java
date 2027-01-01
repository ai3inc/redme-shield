package ai.redme.shield.spring;

import ai.redme.shield.Shield;
import ai.redme.shield.ShieldOptions;
import java.lang.reflect.Method;
import java.util.EnumSet;
import java.util.Locale;
import java.util.function.Function;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.PriorityOrdered;
import org.springframework.core.env.Environment;
import org.springframework.core.type.AnnotatedTypeMetadata;

/**
 * Puts Redme Shield in front of a Spring Boot servlet application (2.x and 3.x). Settings are the REDME_SHIELD_* environment
 * variables, or properties with the same names or in the form redme.shield.allow-paths. redme.shield.enabled=false leaves it
 * out. A {@link Shield} bean of your own replaces the one made here; a {@link ShieldCustomizer} bean changes its settings.
 */
@Configuration
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@Conditional(ShieldAutoConfiguration.Wanted.class)
public class ShieldAutoConfiguration {
    private static final String ENV = "REDME_SHIELD_";
    private static final String ENABLED = "redme.shield.enabled";

    /** redme.shield.enabled is anything but false. A value that cannot be read does not keep the application from starting. */
    static final class Wanted implements Condition {
        @Override
        public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
            try {
                return !"false".equalsIgnoreCase(context.getEnvironment().getProperty(ENABLED));
            } catch (RuntimeException e) {
                return true; // the engine meets the same value, says so and stays off
            }
        }
    }

    /** What keeps the engine from starting must not keep the application from starting. */
    private static void off(String what, Throwable e) {
        // Without the message: that of a setting can hold a part of its value.
        System.err.println("[redme-shield] could not start: " + what + " (" + e.getClass().getSimpleName() + "). The application runs without it; every request passes.");
    }

    /** The engine. When its settings cannot be read, or code that changes them fails, an engine that is switched off. */
    @Bean(destroyMethod = "close")
    @ConditionalOnMissingBean
    public Shield redmeShield(final Environment env, ObjectProvider<ShieldCustomizer> customizers) {
        final String[] at = {""};
        try {
            at[0] = "the setting " + ENABLED + " cannot be read";
            env.getProperty(ENABLED);
            ShieldOptions o = ShieldOptions.from(new Function<String, String>() {
                @Override
                public String apply(String name) {
                    at[0] = "the setting " + name + " cannot be read";
                    String v = env.getProperty(name);
                    return v != null ? v : env.getProperty("redme.shield." + name.substring(ENV.length()).toLowerCase(Locale.ROOT).replace('_', '-'));
                }
            });
            at[0] = "the settings of the actuator cannot be read";
            String own = Actuator.envPath(env);
            if (own != null) {
                o.noDecoyAt(own);
                System.err.println("[redme-shield] the application exposes " + own + ", which shows its settings. The shield does not hide it: let only signed-in operators reach it, or serve it on a management port of its own.");
            }
            at[0] = "a ShieldCustomizer failed";
            for (ShieldCustomizer c : customizers) {
                c.customize(o);
            }
            at[0] = "the engine failed";
            return new Shield(o);
        } catch (Exception e) {
            off(at[0], e);
        } catch (LinkageError e) {
            off(at[0], e);
        }
        return new Shield(new ShieldOptions().disabled(true));
    }

    /**
     * Goes before every other filter, also before the one of server.forward-headers-strategy=framework, which has the highest
     * ordinary precedence too: that one takes the first address in X-Forwarded-For for the client, which is whatever the client
     * wrote there. The engine reads the header itself, from the side of your proxies.
     */
    @SuppressWarnings("rawtypes")
    static final class First extends FilterRegistrationBean implements PriorityOrdered {
        /** The original asks the filter, which is not there when it could not be made. */
        @Override
        protected String getDescription() {
            return "filter redmeShieldFilter";
        }
    }

    /**
     * The filter, first in the chain. Spring Boot 2 and 3 differ in one thing here: whether a filter is one of javax.servlet or
     * of jakarta.servlet. That is asked of the class at hand, so that one configuration serves both.
     */
    @Bean
    @ConditionalOnMissingBean(name = "redmeShieldFilter")
    @SuppressWarnings({"rawtypes", "unchecked"})
    public FilterRegistrationBean redmeShieldFilter(Shield shield) {
        FilterRegistrationBean bean = new First();
        bean.setEnabled(false);
        try {
            for (Method m : FilterRegistrationBean.class.getMethods()) {
                if (m.getName().equals("setFilter") && m.getParameterCount() == 1) {
                    boolean jakarta = m.getParameterTypes()[0].getName().startsWith("jakarta.");
                    Class<?> filter = Class.forName("ai.redme.shield." + (jakarta ? "Jakarta" : "Javax") + "ShieldFilter", true, Shield.class.getClassLoader());
                    m.invoke(bean, filter.getConstructor(Shield.class).newInstance(shield));
                    bean.setDispatcherTypes((EnumSet) filter.getMethod("dispatcherTypes").invoke(null));
                    bean.setEnabled(true);
                    break;
                }
            }
        } catch (Exception e) {
            off("the filter failed", e);
        } catch (LinkageError e) {
            off("the filter failed", e);
        }
        bean.setName("redmeShieldFilter");
        bean.addUrlPatterns("/*");
        bean.addServletNames("*"); // a forward to a servlet by its name has no path
        bean.setOrder(Ordered.HIGHEST_PRECEDENCE);
        return bean;
    }
}
