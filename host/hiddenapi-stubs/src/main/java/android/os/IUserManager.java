package android.os;

import android.content.pm.UserInfo;

public interface IUserManager extends IInterface {
    UserInfo getUserInfo(int userHandle) throws RemoteException;

    abstract class Stub extends Binder implements IUserManager {
        public static IUserManager asInterface(IBinder obj) {
            throw new UnsupportedOperationException("STUB");
        }
    }
}
