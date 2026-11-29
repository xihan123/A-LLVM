package io.github.xihan123.dex2c.core;

import io.github.xihan123.dex2c.runtime.Dex2cRuntime;
import org.junit.jupiter.api.Test;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import static org.junit.jupiter.api.Assertions.*;

class RuntimeRegistrationTest {
    @Test void incompleteBindingWaitsForRegistrationAndReadyBindingDoesNotLock() throws Exception {
        var registered=Dex2cRuntime.class.getDeclaredField("REGISTERED");registered.setAccessible(true);
        @SuppressWarnings("unchecked") var bindings=(Map<Class<?>,Object>)registered.get(null);
        Class<?> bindingType=Class.forName(Dex2cRuntime.class.getName()+"$Binding");
        var constructor=bindingType.getDeclaredConstructor(String.class,java.lang.reflect.Method.class);constructor.setAccessible(true);
        Object binding=constructor.newInstance("publication_probe",null);
        var ready=bindingType.getDeclaredField("registered");ready.setAccessible(true);
        bindings.put(getClass(),binding);
        AtomicReference<Throwable> failure=new AtomicReference<>();CountDownLatch entered=new CountDownLatch(1);
        Thread cold=new Thread(()->{
            entered.countDown();
            try { Dex2cRuntime.ensureRegistered(getClass(),"publication_probe",null); }
            catch(Throwable e) { failure.set(e); }
        });
        cold.setDaemon(true);
        try {
            synchronized(Dex2cRuntime.class) {
                cold.start();assertTrue(entered.await(2,TimeUnit.SECONDS));
                long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(2);
                while(cold.getState()!=Thread.State.BLOCKED && cold.isAlive() && System.nanoTime()<deadline)Thread.sleep(1);
                assertEquals(Thread.State.BLOCKED,cold.getState(),"a published binding is not a completed native registration");
                ready.setBoolean(binding,true);
            }
            cold.join(2000);assertFalse(cold.isAlive());assertNull(failure.get());
            CountDownLatch done=new CountDownLatch(1);
            Thread warm=new Thread(()->{
                try { Dex2cRuntime.ensureRegistered(getClass(),"publication_probe",null); }
                catch(Throwable e) { failure.set(e); }
                finally { done.countDown(); }
            });
            warm.setDaemon(true);
            synchronized(Dex2cRuntime.class) {
                warm.start();assertTrue(done.await(2,TimeUnit.SECONDS),"warm registration must not acquire the runtime monitor");
            }
            assertNull(failure.get());
        } finally { bindings.remove(getClass()); }
    }
}
