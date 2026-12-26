package android.app;

import android.content.IIntentReceiver;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Binder;
import android.os.Bundle;
import android.os.IBinder;
import android.os.IInterface;
import android.os.RemoteException;

public interface IActivityManager extends IInterface {
    Intent registerReceiver(IApplicationThread caller, String callerPackage,
                            IIntentReceiver receiver, IntentFilter filter,
                            String requiredPermission, int userId, int flags) throws RemoteException;

    Intent registerReceiverWithFeature(IApplicationThread caller, String callerPackage,
                                       String callingFeatureId, IIntentReceiver receiver, IntentFilter filter,
                                       String requiredPermission, int userId, int flags) throws RemoteException;

    Intent registerReceiverWithFeature(IApplicationThread caller, String callerPackage, String callingFeatureId,
                                       String receiverId, IIntentReceiver receiver, IntentFilter filter,
                                       String requiredPermission, int userId, int flags) throws RemoteException;

    void finishReceiver(IBinder caller, int resultCode, String resultData,
                        Bundle resultExtras, boolean resultAbort, int flags) throws RemoteException;

    abstract class Stub extends Binder implements IActivityManager {
        public static IActivityManager asInterface(IBinder obj) {
            throw new UnsupportedOperationException("STUB");
        }
    }
}
