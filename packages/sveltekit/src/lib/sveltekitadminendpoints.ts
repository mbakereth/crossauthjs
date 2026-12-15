// Copyright (c) 2026 Matthew Baker.  All rights reserved.  Licenced under the Apache Licence 2.0.  See LICENSE file
import { SvelteKitServer } from './sveltekitserver';
import { logClient, SvelteKitSessionServer } from './sveltekitsession';
import type { SvelteKitSessionServerOptions } from './sveltekitsession';
import { TokenEmailer } from '@crossauth/backend';
import type { UserStorage, AuthenticationParameters } from '@crossauth/backend';
import type { User, UserInputFields } from '@crossauth/common';
import { CrossauthError, CrossauthLogger, j, ErrorCode, UserState, logAsWarnOrError } from '@crossauth/common';
import type { RequestEvent } from '@sveltejs/kit';
import { JsonOrFormData } from './utils';

interface AdminProxy {
    skipAdminCheck?: boolean,
    additionalEditableFields? : string[],
    additionalFields? : {[key:string]:any}
}
/**
 * Return type for {@link SvelteKitAdminEndpoints.updateUser}
 * {@link SvelteKitAdminEndpoints.updateUserEndpoint} load. 
 * 
 * See class documentation for {@link SvelteKitUserEndpoints} for more details.
 */
export interface AdminUpdateUserPageData {
    user? : User,
    csrfToken?: string,
    error?: string,
    errors?: string[],
    errorCode?: number,
    errorCodeName?: string,
    allowedFactor2: {
        name: string;
        friendlyName: string;
        configurable: boolean;
    }[],
    editUser?: User,
};

/**
 * Return type for {@link SvelteKitAdminEndpoints.updateUser}
 * {@link SvelteKitAdminEndpoints.updateUserEndpoint} action. 
 * 
 * See class documentation for {@link SvelteKitUserEndpoints} for more details.
 */
export interface AdminUpdateUserActionData {
    user? : User,
    error?: string,
    errors?: string[],
    errorCode?: number,
    errorCodeName?: string,
    formData?: {[key:string]:string},
    ok: boolean,
    info? : string
};

/**
 * Return type for {@link SvelteKitAdminEndpoints.changePassword}
 * {@link SvelteKitAdminEndpoints.changePasswordEndpoint} load. 
 * 
 * See class documentation for {@link SvelteKitUserEndpoints} for more details.
 */
export interface AdminChangePasswordPageData {
    editUser? : User,
    user? : User,
    csrfToken? : string,
    error?: string,
    errors?: string[],
    errorCode?: number,
    errorCodeName?: string,
};

/**
 * Return type for {@link SvelteKitAdminEndpoints.changePassword}
 * {@link SvelteKitAdminEndpoints.changePasswordEndpoint} action. 
 * 
 * See class documentation for {@link SvelteKitUserEndpoints} for more details.
 */
export interface AdminChangePasswordActionData {
    user? : User,
    error?: string,
    errors?: string[],
    errorCode?: number,
    errorCodeName?: string,
    formData?: {[key:string]:string},
    ok: boolean
};

/**
 * Return type for {@link SvelteKitAdminEndpoints.createUser}
 * {@link SvelteKitAdminEndpoints.createUserEndpoint} load. 
 * 
 * See class documentation for {@link SvelteKitUserEndpoints} for more details.
 */
export interface AdminCreateUserPageData {
    user? : User,
    csrfToken? : string,
    error?: string,
    errors?: string[],
    errorCode?: number,
    errorCodeName?: string,
    allowedFactor2: {
        name: string;
        friendlyName: string;
        configurable: boolean;
    }[],
};

/**
 * Return type for {@link SvelteKitAdminEndpoints.createUser}
 * {@link SvelteKitAdminEndpoints.createUserEndpoint} action. 
 * 
 * See class documentation for {@link SvelteKitUserEndpoints} for more details.
 */
export interface AdminCreateUserActionData {
    user? : UserInputFields,
    factor2Data?:  {
        userData: { [key: string]: any },
        username: string,
        csrfToken?: string | undefined,
        factor2: string,
    },
    error?: string,
    errors? : string[]
    errorCode?: number,
    errorCodeName?: string,
    formData?: {[key:string]:string|undefined},
    ok: boolean,
};

/**
 * Return type for {@link SvelteKitAdminEndpoints.deleteUser}
 * {@link SvelteKitAdminEndpoints.deleteUserEndpoint} load. 
 * 
 * See class documentation for {@link SvelteKitUserEndpoints} for more details.
 */
export interface AdminDeleteUserPageData {
    user? : User,
    csrfToken? : string,
    error?: string,
    errors?: string[],
    errorCode?: number,
    errorCodeName?: string,
    username? : string,
};

/**
 * Return type for {@link SvelteKitAdminEndpoints.deleteUser}
 * {@link SvelteKitAdminEndpoints.deleteUserEndpoint} action. 
 * 
 * See class documentation for {@link SvelteKitUserEndpoints} for more details.
 */
export interface AdminDeleteUserActionData {
    user? : User,
    error?: string,
    errors?: string[],
    errorCode?: number,
    errorCodeName?: string,
    ok: boolean
};

/**
 * Return type for {@link SvelteKitAdminEndpoints.searchUsers}
 * {@link SvelteKitAdminEndpoints.searchUsersEndpoint} load. 
 * 
 * See class documentation for {@link SvelteKitUserEndpoints} for more details.
 */
export interface SearchUsersPageData {
    user? : User,
    editUser? : User,
    csrfToken? : string,
    error? : string,
    errors?: string[],
    errorCode?: number,
    errorCodeName?: string,
};

/**
 * Return type for {@link SvelteKitAdminEndpoints.searchUsers}
 * {@link SvelteKitAdminEndpoints.searchUsersEndpoint} action. 
 * 
 * See class documentation for {@link SvelteKitUserEndpoints} for more details.
 */
export interface SearchUsersActionData {
    ok : boolean,
    users?: User[],
    skip : number,
    take : number,
    search? : string,
    error? : string,
    errors? : string[],
    errorCode?: number,
    errorCodeName?: string,
    hasPrevious : boolean,
    hasNext : boolean,
};

/**
 * Default function for searching users.
 * 
 * Returns the user who's username exactly matches the search term
 * 
 * @param searchTerm the term to search for
 * @param userStorage where users are stored
 * @param skip skip this many matches from the start
 * @param _take take this many results (ignored as always returns 0 or 1 matches)
 * @returns matching users as an array
 */
async function defaultUserSearchFn(searchTerm: string,
    userStorage: UserStorage, skip = 0, _take = 10) : Promise<User[]> {
        let users : User[] = [];
    if (skip > 0) return [];
    try {
        const {user} = 
            await userStorage.getUserByUsername(searchTerm);
            users.push(user);
    } catch (e1) {
        const ce1 = CrossauthError.asCrossauthError(e1);
        if (ce1.code != ErrorCode.UserNotExist) {
            CrossauthLogger.logger.debug(j({err: ce1}));
            throw ce1;
        }
        try {
            const {user} = 
                await userStorage.getUserByEmail(searchTerm);
                users.push(user);
        } catch (e2) {
            const ce2 = CrossauthError.asCrossauthError(e2);
            if (ce2.code != ErrorCode.UserNotExist) {
                CrossauthLogger.logger.debug(j({err: ce2}));
                throw ce1;
            }
        }
    }
    return users;

}

/**
 * Provides endpoints for users to login, logout and maintain their 
 * own account.
 * 
 * This is created automatically when {@link SvelteKitServer} is instantiated.
 * The endpoints are available through `SvelteKitServer.sessionServer.adminEndpoints`.
 * 
 * The methods in this class are designed to be used in
 * `+*_server.ts` files in the `load` and `actions` exports.  You can
 * either use the low-level functions such as {@link updateUser} or use
 * the `action` and `load` members of the endpoint objects.
 * For example, for {@link updateUserEndpoint}
 * 
 * ```
 * export const load = crossauth.sessionServer?.adminEndpoints.updateUserEndpoint.load ?? crossauth.dummyLoad;
 * export const actions = crossauth.sessionServer?.adminEndpoints.updateUserEndpoint.actions ?? crossauth.dummyActions;
 * ```
 * The `?? crossauth.dummyLoad` and `?? crossauth.dummyActions` is to stop
 * typescript complaining as the `sessionServer` member of the 
 * {@link SvelteKitServer} object may be undefined, because
 * some application do not have a session server.
 * 
 * **Endpoints**
 * 
 * These endpoints can only be called if an admin user is logged in, as defined
 * by the {@link SvelteKitServer.isAdminFn}.  If the user does not
 * have this permission, a 401 error is raised.
 * 
 * | Name                       | Description                                                | PageData (returned by load)                                                      | ActionData (return by actions)                                   | Form fields expected by actions                             | URL param |
 * | -------------------------- | ---------------------------------------------------------- | -------------------------------------------------------------------------------- | ---------------------------------------------------------------- | ----------------------------------------------------------- | --------- |
 * | baseEndpoint               | This PageData is returned by all endpoints' load function. | - `user` logged in {@link @crossauth/common!User}                                | *Not provided*                                                   |                                                             |           |
 * |                            |                                                            | - `csrfToken` CSRF token if enabled                                              |                                                                  |                                                             |           |                                                                                  | loginPage                | 
 * | -------------------------- | ---------------------------------------------------------- | -------------------------------------------------------------------------------- | ---------------------------------------------------------------- | ----------------------------------------------------------- | --------- |
 * | searchUsersEndpoint        | Returns a paginated set of users or those matchign search  | See return of searchUsers                                                        | *Not provided*                                                   |                                                             |           |
 * | -------------------------- | ---------------------------------------------------------- | -------------------------------------------------------------------------------- | ---------------------------------------------------------------- | ----------------------------------------------------------- | --------- |
 * | updateUserEndpoint         | Update a user's details                                    | - `allowedFactor2` see {@link SvelteKitAdminEndpoints}.`signupEndpoint`          | `default`:                                                       | `default`:                                                  | `id`      |
 * |                            |                                                            | - `editUser` the {@link @crossauth/common!User} being edited                     |  - see {@link SvelteKitAdminEndpoints.updateUser} return          |  - see {@link SvelteKitAdminEndpoints.updateUser} event      |           |
 * | -------------------------- | ---------------------------------------------------------- | -------------------------------------------------------------------------------- | ---------------------------------------------------------------- | ----------------------------------------------------------- | --------- |
 * | changePasswordEndpoint     | Update a user's password                                   | - `next` page to load on szccess                                                 | `default`:                                                       | `default`:                                                  | `id`      |
 * |                            |                                                            | - `editUser` the {@link @crossauth/common!User} being edited                     |  - see {@link SvelteKitAdminEndpoints.changePassword} return      |  - see {@link SvelteKitAdminEndpoints.changePassword} event  |           |
 * | -------------------------- | ---------------------------------------------------------- | -------------------------------------------------------------------------------- | ---------------------------------------------------------------- | ----------------------------------------------------------- | --------- |
 * | createUserEndpoint         | Creates a new user                                         | - `allowedFactor2` see {@link SvelteKitAdminEndpoints}.`signupEndpoint`          | `default`:                                                       | `default`:                                                  | `id`      |
 * |                            |                                                            |                                                                                  |  - see {@link SvelteKitAdminEndpoints.createUser} return          |  - see {@link SvelteKitAdminEndpoints.createUser} event      |           |
 * | -------------------------- | ---------------------------------------------------------- | -------------------------------------------------------------------------------- | ---------------------------------------------------------------- | ----------------------------------------------------------- | --------- |
 * | deleteUser                 | Deletes a user                                             | - `error` error message if user ID doesn't exist                                 | `default`:                                                       | `default`:                                                  | `id`      |
 * |                            |                                                            |                                                                                  |  - see {@link SvelteKitAdminEndpoints.deleteUser} return          |  - see {@link SvelteKitAdminEndpoints.deleteUser} event      |           |
 * @namespace
 */
export class SvelteKitAdminEndpoints {
    private sessionServer : SvelteKitSessionServer;
    private userSearchFn : 
        (searchTerm : string, userStorage : UserStorage, skip? : number, take? : number) => Promise<User[]> =
        defaultUserSearchFn;

    constructor(sessionServer : SvelteKitSessionServer,
        options : SvelteKitSessionServerOptions
    ) {
        this.sessionServer = sessionServer;
        if (options.userSearchFn) this.userSearchFn = options.userSearchFn
    }

    /** Returns whether there is a user logged in with a cookie-based session
     */
    isSessionUser(event: RequestEvent) {
        return event.locals.user != undefined && event.locals.authType == "cookie";
    }
    
    /**
     * Returns either a list of all users or users matching a search term.
     * 
     * The returned list is pagenaed using the `skip` and `take` parameters.
     * 
     * The searching is done with `userSearchFn` that was passed in the
     * options (see {@link SvelteKitSessionServerOptions }).  THe default
     * is an exact username match.
     * 
     * By default, the searh and pagination parameters are taken from 
     * the query parameters in the request but can be overridden.
     * 
     * @param event the Sveltekit request event.  The following query parameters
     *        are read:
     *   - `search` the search term which is ignored if it is undefined, null
     *      or the empty string.
     *   - `skip` the number to start returning from.  0 if not defined
     *   - `take` the maximum number to return.  10 if not defined.
     * @param searchTerm overrides the search term from the query.
     * @param skip overrides the skip term from the query
     * @param take overrides the take term from the query
     * 
     * @return an object with the following members:
     *   - `ok` true or false depending on whether there was an error
     *   - `users` the matching array of users
     *   - `error` error message if `ok` is false
     *   - `exception` a {@link @crossauth/common!CrossauthError} if there was
     *      an error.
     *   - `search` the search term that was used
     *   - `skip` the skip term that was used
     *   - `take` the take term that was used
     *   - `hasNext` whether there are still more results after the ones that
     *      were returned
     *   - `hasPrevious` whether there are more results before the ones that
     *      were returned.
     */
    async searchUsers(event : RequestEvent, searchTerm? : string, skip? : number, take? : number)
        : Promise<SearchUsersActionData> {

        try {

        if (!this.sessionServer.userStorage) throw new CrossauthError(ErrorCode.Configuration, "Must provide user storage to use this function");

        // can only call this if logged in as admin
        if (!event.locals.user || !SvelteKitServer.isAdminFn(event.locals.user)) {
            this.sessionServer.error(401);
        }

        let users : User[] = [];
            let prevUsers : User[] = [];
            let nextUsers : User[] = [];
            if (!skip) {
                try {
                    const str = event.url.searchParams.get("skip");
                    if (str) skip = parseInt(str);
                } catch (e) {
                    CrossauthLogger.logger.warn(j({cerr: e, message: "skip parameter is not an integer", ...logClient(event)}))
                }
    
            }
            if (!skip) skip = 0;
            if (!take) {
                try {
                    const str = event.url.searchParams.get("take");
                    if (str) take = parseInt(str);
                } catch (e) {
                    CrossauthLogger.logger.warn(j({cerr: e, message: "take parameter is not an integer", ...logClient(event)}))
                }
            }
            if (!take) take = 10;
        
            const searchFromUrl = event.url.searchParams.get("search");
            if (!searchTerm && searchFromUrl != null && searchFromUrl != "") 
                searchTerm = searchFromUrl;
            if (!searchTerm) searchTerm = "";
            if (searchTerm.length == 0) searchTerm = undefined;
            
            if (searchTerm) {
                users = await this.userSearchFn(searchTerm, 
                    this.sessionServer.userStorage, skip, take);
                if (skip > 0) {
                    prevUsers = await this.userSearchFn(searchTerm, 
                        this.sessionServer.userStorage, skip-1, 1);

                }
                } else {
                    users = 
                        await this.sessionServer.userStorage.getUsers(skip, 
                            take);
                    if (users.length == take) {
                        nextUsers = 
                            await this.sessionServer.userStorage.getUsers(skip+take, 
                                1);

                    }
                }

                return {
                ok: true,
                users,
                skip,
                take,
                hasPrevious: prevUsers.length > 0,
                hasNext: nextUsers.length > 0,
                search: searchTerm
            }

        } catch (e) {
            const ce = CrossauthError.asCrossauthError(e);
            CrossauthLogger.logger.debug(j({err: ce}));
            logAsWarnOrError(ce, j({cerr: ce, ...logClient(event)}));
            return {
                ok: false,
                error: ce.message,
                errors: ce.messages,
                errorCode: ce.code,
                errorCodeName: ce.codeName,
                hasPrevious: false,
                hasNext : false,
                skip: skip ?? 0, 
                take: take ?? 10,
                search: searchTerm,
            }
        }

    }

    /**
     * Call this to update a user's details.
     * 
     * If you try updating factor2, the user will be asked to reset factor2
     * upon next login.
     * 
     * If you do not set a password, user will be sent a password reset
     * token to set a new one.
     * 
     * @param event the Sveltekit event.  The form fields used are
     *   - `username` the desired username
     *   - `factor2` the desiredf second factor
     *   - `state` the desired state, which will be overridden if the
     *     user has to reset password and/or factor2
     *   - `user_*` anything prefixed with `user` that is also in
     *     the `userEditableFields` or `adminEditableFields` options
     *     passed when constructing the
     *     user storage object will be added to the {@link @crossauth/common!User}
     *     object (with `user_` removed).
     * 
     * @returns object with:
     * 
     *   - `ok` true if creation and login were successful, 
     *      false otherwise.
     *     even if factor2 authentication is required, this will still
     *     be true if there was no error.
     *   - `formData` the form fields extracted from the request
     *   - `error` an error message or undefined
     *   - `exception` a {@link @crossauth/common!CrossauthError} if an
     *     exception was raised
     */
    async updateUser(user : User, event: RequestEvent, adminProxy? : AdminProxy) : Promise<AdminUpdateUserActionData> {

        let formData : {[key:string]:string}|undefined = undefined;
        try {
            if (!this.sessionServer.userStorage) throw new CrossauthError(ErrorCode.Configuration, "Must provide user storage to use this function");

            // get form data
            var data = new JsonOrFormData();
            await data.loadData(event);
            formData = data.toObject();

            // can only call this if logged in as admin
            if (!event.locals.user || (!SvelteKitServer.isAdminFn(event.locals.user) && !adminProxy?.skipAdminCheck)) {
                this.sessionServer.error(401);
            }

            // CSRF token must be valid if we are using them
            if (this.isSessionUser(event) && this.sessionServer.enableCsrfProtection && !event.locals.csrfToken) throw new CrossauthError(ErrorCode.InvalidCsrf);

            const oldFactor2 = user.factor2;
            const oldState = user.state;
            user.state = formData.state ?? "active";
            let editableFields = [...this.sessionServer.userStorage.userEditableFields];
            if (event.locals.user && SvelteKitServer.isAdminFn(event.locals.user)) {
                editableFields = [...editableFields, ...this.sessionServer.userStorage.adminEditableFields]
            } else if (adminProxy?.additionalEditableFields) {
                editableFields = [...editableFields, ...adminProxy?.additionalEditableFields]
            }
            user = this.sessionServer.updateUserFn(user, 
                event,
                formData,
                editableFields);
            if (adminProxy?.additionalFields) {
                user = {
                    ...user,
                    ...adminProxy?.additionalFields
                }
            }
            const factor2ResetNeeded = user.factor2 && user.factor2 != "none" && user.factor2 != oldFactor2;
            if (factor2ResetNeeded && !(user.state == oldState || user.state == "factor2ResetNeeded")) {
                throw new CrossauthError(ErrorCode.BadRequest, "Cannot change both factor2 and state at the same time");
            }
            if (factor2ResetNeeded) {
                user.state = UserState.factor2ResetNeeded;
                CrossauthLogger.logger.warn(j({message: `Setting state for user to ${UserState.factor2ResetNeeded}`, 
                username: user.username, userid: user.id, ip: event.getClientAddress()}));
            } 

            // validate the new user using the implementor-provided function
            let errors = this.sessionServer.validateUserFn(user);
            if (errors.length > 0) {
                throw new CrossauthError(ErrorCode.FormEntry, errors);
            }

            // update the user
            const resp = await this.sessionServer.sessionManager.updateUser(user, user, true, true);
            let info: string|undefined = undefined;
            if (resp.emailVerificationTokenSent) {
                CrossauthLogger.logger.info(j({
                    message: "Email verification message sent", 
                    ...logClient(event),
                    targetUser: user.username,
                    targetUserid: user.id,
                }))
                info = "An email verification token has been sent to the user";
            } else if (resp.passwordResetTokenSent) {
                CrossauthLogger.logger.info(j({
                    message: "Password reset token sent", 
                    ...logClient(event),
                    targetUser: user.username,
                    targetUserid: user.id,
                }))
                info = "A password reset token has been sent to the user";
            }
            CrossauthLogger.logger.info(j({
                message: "Update user as admin successful", 
                ...logClient(event),
                targetUser: user.username,
                targetUserid: user.id,
            }))
            return {
                ok: true,
                formData: formData,
                info
            };

        } catch (e) {
            // let Sveltekit redirect and 401 error through
            if (SvelteKitServer.isSvelteKitRedirect(e)) throw e;
            if (SvelteKitServer.isSvelteKitError(e, 401)) throw e;

            let ce = CrossauthError.asCrossauthError(e, "Couldn't log in");
            CrossauthLogger.logger.debug(j({err: ce}));
            logAsWarnOrError(ce, j({
                message: "Update user as admin unsuccessful", 
                ...logClient(event),
                targetUser: user.username,
                targetUserid: user.id,
                cerr: ce
            }))
            return {
                error: ce.message,
                errors: ce.messages,
                errorCode: ce.code,
                errorCodeName: ce.codeName,
                ok: false,
                formData,
            }

        }
    }

    /**
     * Call this with POST data to change the logged-in user's password
     * 
     * @param user the user to edit
     * @param event the Sveltekit event.  This should contain
     *   - `old_`*secrets` (eg `old_password`) the existing secret.
     *   - `new_`*secrets` (eg `new_password`) the new secret.
     *   - `repeat_`*secrets` (eg `repeat_password`) repeat of the new secret.

     * @returns object with:
     * 
     *   - `ok` true if creation and login were successful, 
     *      false otherwise.
     *   - `user` the user if successful
     *   - `error` an error message or undefined
     *   - `exception` a {@link @crossauth/common!CrossauthError} if an
     *     exception was raised
     *   - `formData` the form fields extracted from the request
     */
    async changePassword(user : User, event : RequestEvent, adminProxy? : AdminProxy) : Promise<AdminChangePasswordActionData> {
        let formData : {[key:string]:string}|undefined = undefined;
        try {
            // get form data
            var data = new JsonOrFormData();
            await data.loadData(event);
            formData = data.toObject();

            // can only call this if logged in as admin
            if (!event.locals.user || (!SvelteKitServer.isAdminFn(event.locals.user) && !adminProxy?.skipAdminCheck)) {
                this.sessionServer.error(401);
            }

            //this.validateCsrfToken(request)
            if (this.isSessionUser(event) && 
                this.sessionServer.enableCsrfProtection && !event.locals.csrfToken) {
                throw new CrossauthError(ErrorCode.InvalidCsrf);
            }
    
            // get the authenticator for factor1 (passwords on factor2 are not supported)
            const authenticator = this.sessionServer.authenticators[user.factor1];

            // the form should contain old_{secret}, new_{secret} and repeat_{secret}
            // extract them, making sure the secret is a valid one
            const secretNames = authenticator.secretNames();
            let oldSecrets : AuthenticationParameters|undefined = {};
            let newSecrets : AuthenticationParameters = {};
            let repeatSecrets : AuthenticationParameters|undefined = {};
            for (let field in formData) {
                if (field.startsWith("new_")) {
                    const name = field.replace(/^new_/, "");
                    if (secretNames.includes(name)) newSecrets[name] = formData[field];
                } else if (field.startsWith("old_")) {
                    const name = field.replace(/^old_/, "");
                    if (secretNames.includes(name)) oldSecrets[name] = formData[field];
                } else if (field.startsWith("repeat_")) {
                    const name = field.replace(/^repeat_/, "");
                    if (secretNames.includes(name)) repeatSecrets[name] = formData[field];
                }
            }
            for (let name in secretNames) {
                if ((newSecrets[name] && repeatSecrets[name] && newSecrets[name] != repeatSecrets[name]) || 
                    (newSecrets[name] && !repeatSecrets[name]) || 
                    (!newSecrets[name] && repeatSecrets[name])) {
                        throw new CrossauthError(ErrorCode.PasswordMatch, ["Passwords do not match"])
                    }
            }
            if (Object.keys(repeatSecrets).length === 0) repeatSecrets = undefined;
            if (Object.keys(oldSecrets).length === 0) oldSecrets = undefined;

            // validate the new secret - this is through an implementor-supplied function
            let errors = authenticator.validateSecrets(newSecrets);
            if (errors.length > 0) {
                throw new CrossauthError(ErrorCode.PasswordFormat, errors);
            }

            // validate the old secrets, check the new and repeat ones match and 
            // update if valid
            try {
                await this.sessionServer.sessionManager.changeSecrets(user.username,
                    1,
                    newSecrets,
                    repeatSecrets,
                    oldSecrets,
                );
            } catch (e) {
                const ce = CrossauthError.asCrossauthError(e);
                CrossauthLogger.logger.debug(j({err: e}));
                throw ce; 
            }
    
            CrossauthLogger.logger.info(j({
                message: "Change password as admin successful", 
                ...logClient(event),
                targetUser: user.username,
                targetUserid: user.id,
            }))

            return {
                ok: true,
                formData: formData,
            };

        } catch (e) {
            // let Sveltekit redirect and 401 error through
            if (SvelteKitServer.isSvelteKitRedirect(e)) throw e;
            if (SvelteKitServer.isSvelteKitError(e, 401)) throw e;

            let ce = CrossauthError.asCrossauthError(e, "Couldn't change password");
            CrossauthLogger.logger.debug(j({err: ce}));
            logAsWarnOrError(ce, j({
                message: "Change password as admin unsuccessful", 
                ...logClient(event),
                targetUser: user.username,
                targetUserid: user.id,
                cerr: ce
            }))
            return {
                error: ce.message,
                errors: ce.messages,
                errorCode: ce.code,
                errorCodeName: ce.codeName,
                ok: false,
                formData,
            }
        }
    }

    /**
     * Creates an account. 
     * 
     * Form data is returned unless there was an error extrafting it. 
     * 
     * Initiates user login if creation was successful. 
     * 
     * If login was successful, no factor2 is needed
     * and no email verification is needed, the user is returned.
     * 
     * If email verification is needed, `emailVerificationRequired` is 
     * returned as `true`.
     * 
     * If factor2 configuration is required, `factor2Required` is returned
     * as `true`.
     * 
     * @param event the Sveltekit event.  The form fields used are
     *   - `username` the desired username
     *   - `factor2` which must be in the `allowedFactor2` option passed
     *     to the constructor.
     *   - *secrets* (eg `password`) which are factor1 authenticator specific
     *   - `repeat_`*secrets* (eg `repeat_password`)
     *   - `user_*` anything prefixed with `user` that is also in
     *   - the `userEditableFields` option passed when constructing the
     *     user storage object will be added to the {@link @crossauth/common!User}
     *     object (with `user_` removed).
     * 
     * @returns object with:
     * 
     *   - `ok` true if creation and login were successful, 
     *      false otherwise.
     *     even if factor2 authentication is required, this will still
     *     be true if there was no error.
     *   - `user` the user if login was successful
     *   - `formData` the form fields extracted from the request
     *   - `error` an error message or undefined
     *   - `exception` a {@link @crossauth/common!CrossauthError} if an
     *     exception was raised
     *   - `factor2Required` if true, second factor authentication is needed
     *     to complete login
     *   - `factor2Data` contains data that needs to be passed to the user's
     *      chosen factor2 authenticator
     *   - `emailVerificationRequired` if true, the user needs to click on
     *     the link emailed to them to complete signup.
     */
    async createUser(event : RequestEvent, adminProxy? : AdminProxy) : Promise<AdminCreateUserActionData> {

        let formData : {[key:string]:string|undefined}|undefined = undefined;
        let username = "";
        try {
            if (!this.sessionServer.userStorage) throw new CrossauthError(ErrorCode.Configuration, "Must provide user storage to use this function");

            // get form data
            var data = new JsonOrFormData();
            await data.loadData(event);
            formData = data.toObject();
            username = data.get('username') ?? "";
            let user : UserInputFields|undefined;

            // can only call this if logged in as admin
            if (!event.locals.user || (!SvelteKitServer.isAdminFn(event.locals.user) && !adminProxy?.skipAdminCheck)) {
                this.sessionServer.error(401);
            }
            
            // throw an error if the CSRF token is invalid
            if (this.isSessionUser(event) && this.sessionServer.enableCsrfProtection && !event.locals.csrfToken) 
                throw new CrossauthError(ErrorCode.InvalidCsrf);

            if (username == "") throw new CrossauthError(ErrorCode.InvalidUsername, "Username field may not be empty");
            
            // get factor2 from user input
            if (!formData.factor2) {
                formData.factor2 = this.sessionServer.allowedFactor2Names[0]; 
            }
            if (formData.factor2 && 
                !(this.sessionServer.allowedFactor2Names.includes(formData.factor2??"none"))) {
                throw new CrossauthError(ErrorCode.Forbidden, 
                    "Illegal second factor " + formData.factor2 + " requested");
            }
            if (formData.factor2 == "none" || formData.factor2 == "") {
                formData.factor2 = undefined;
            }
    
            let editableFields = [...this.sessionServer.userStorage.userEditableFields];
            if (event.locals.user && SvelteKitServer.isAdminFn(event.locals.user)) {
                editableFields = [...editableFields, ...this.sessionServer.userStorage.adminEditableFields]
            } else if (adminProxy?.additionalEditableFields) {
                editableFields = [...editableFields, ...adminProxy?.additionalEditableFields]
            }

            // call implementor-provided function to create the user object (or our default)
            user = 
                this.sessionServer.createUserFn(event, formData, 
                    editableFields,
                this.sessionServer.adminAllowedFactor1);

            if (adminProxy?.additionalFields) {
                user = {
                    ...user,
                    ...adminProxy?.additionalFields
                }
            }

            const secretNames = this.sessionServer.authenticators[user.factor1].secretNames();
            const editableSecrets = this.sessionServer.authenticators[user.factor1].canUpdateSecrets()
            let hasSecrets = true;
            for (let secret of secretNames) {
                if (!formData[secret] && !formData["repeat_"+secret]) hasSecrets = false;
            }
            // ask the authenticator to validate the user-provided secret
            let passwordErrors : string[] = [];
            let repeatSecrets : AuthenticationParameters|undefined = {};
            if (hasSecrets) {
                passwordErrors = this.sessionServer.authenticators[user.factor1].validateSecrets(formData);
                // get the repeat secrets (secret names prefixed with repeat_)
                for (let field in formData) {
                    if (field.startsWith("repeat_")) {
                        const name = field.replace(/^repeat_/, "");
                        // @ts-ignore as it complains about request.body[field]
                        if (secretNames.includes(name)) repeatSecrets[name] = 
                        formData[field];
                    }
                }
                if (Object.keys(repeatSecrets).length === 0) repeatSecrets = undefined;
            }

            // If a password wasn't given, force the user to do a passowrd
            // reset on login
            if (!hasSecrets && editableSecrets) { 
                if (formData.factor2 == undefined) user.state =UserState.passwordResetNeeded;
                else user.state =UserState.passwordAndFactor2ResetNeeded;
            } else if (formData.factor2 != undefined) user.state =UserState.factor2ResetNeeded;

            // call the implementor-provided hook to validate the user fields
            let userErrors = this.sessionServer.validateUserFn(user);
            // report any errors
            let errors = [...userErrors, ...passwordErrors];
            if (errors.length > 0) {
                throw new CrossauthError(ErrorCode.FormEntry, errors);
            }

            const newUser = await this.sessionServer.sessionManager.createUser(user,
                formData, repeatSecrets, true, !hasSecrets);
    
            if (!hasSecrets && editableSecrets) {
                let email = formData.username;
                let column = "username"
                if ("user_email" in formData) {
                    email = formData.user_email;
                    column = "email"
                }
                TokenEmailer.validateEmail(email);
                if (!email) throw new CrossauthError(ErrorCode.FormEntry, "No password given but no email address found either");
                await this.sessionServer.sessionManager.requestPasswordReset(email, column);
            }

            CrossauthLogger.logger.info(j({
                message: "Create user as admin successful", 
                ...logClient(event),
                targetUser: user.username,
                targetUserid: user.id,
            }))

            return { ok: true, user: newUser,  formData};

        } catch (e) {
            let ce = CrossauthError.asCrossauthError(e, "Create user unsuccessful");
            CrossauthLogger.logger.debug(j({err: ce}));
            logAsWarnOrError(ce, j({
                message: "Create user as admin unsuccessful", 
                ...logClient(event),
                targetUser: username,
                cerr: ce,
            }))
            return {
                error: ce.message,
                errors: ce.messages,
                errorCode: ce.code,
                errorCodeName: ce.codeName,
                ok: false,
                formData,
            }
        }
    }
    
    /**
     * Call this to delete the logged-in user
     * 
     * @param event the Sveltekit event.  

     * @returns object with:
     * 
     *   - `ok` true if creation and login were successful, 
     *      false otherwise.
     *   - `error` an error message or undefined
     *   - `exception` a {@link @crossauth/common!CrossauthError} if an
     *     exception was raised
     */
    async deleteUser(event : RequestEvent, adminProxy? : AdminProxy) : Promise<AdminDeleteUserActionData> {
        if (!event.locals.user || (!SvelteKitServer.isAdminFn(event.locals.user) && !adminProxy?.skipAdminCheck)) this.sessionServer.error(event, 401);
        if (!this.sessionServer.userStorage) throw new CrossauthError(ErrorCode.Configuration, "Must provide user storage to use this function");
        let userid : string|number|undefined = undefined;
        let username = "";
        try {

            userid = event.params.id;
            if (!userid) throw new CrossauthError(ErrorCode.BadRequest, "User ID is undefined");
            const ret = this.sessionServer.userStorage.getUserById(userid, {
                skipEmailVerifiedCheck: true,
                skipActiveCheck: true,
            })
            username = (await ret).user.username;

            // throw an error if the CSRF token is invalid
            if (this.sessionServer.enableCsrfProtection && !event.locals.csrfToken) {
                throw new CrossauthError(ErrorCode.InvalidCsrf);
            }
        
            // can only call this if logged in as admin
            if (!event.locals.user || !SvelteKitServer.isAdminFn(event.locals.user)) {
                this.sessionServer.error(401);
            }

            await this.sessionServer.userStorage.deleteUserById(userid);

            CrossauthLogger.logger.info(j({
                message: "Create user as admin successful", 
                ...logClient(event),
                targetUser: username,
                targetUserid: userid,
            }))

            return {
                ok: true,

            };

        } catch (e) {
            let ce = CrossauthError.asCrossauthError(e, "Couldn't delete account");
            logAsWarnOrError(ce, j({
                message: "Create user as admin unsuccessful", 
                ...logClient(event),
                targetUser: username,
                targetUserid: userid,
                cerr: ce,
            }))
            return {
                error: ce.message,
                errors: ce.messages,
                errorCode: ce.code,
                errorCodeName: ce.codeName,
                ok: false,
            }
        }
    }
    
    
    ///////////////////////////////////////////////////////////////////
    // endpoints 

    baseEndpoint(event : RequestEvent) {
        return {
            user : event.locals.user,
            csrfToken: event.locals.csrfToken,
        }
    }

    readonly searchUsersEndpoint = {
        load: async ( event: RequestEvent ) : Promise<SearchUsersPageData> => {
            if (!event.locals.user || !SvelteKitServer.isAdminFn(event.locals.user)) this.sessionServer.error(event, 401);
            const resp = await this.searchUsers(event);
            return {
                ...this.baseEndpoint(event),
                ...resp,
            };
        },
    };

    private async getUserFromParam(event : RequestEvent, paramName="id") : Promise<{user? : User, exception? : CrossauthError}> {
        let userid = event.params[paramName];
        if (!userid) {
            return {exception: new CrossauthError(ErrorCode.BadRequest, "Must give user id")};

        }
        try {
            if (!this.sessionServer.userStorage) throw new CrossauthError(ErrorCode.Configuration, "Must provide user storage to use this function");
            const resp = await this.sessionServer.userStorage.getUserById(userid, {skipEmailVerifiedCheck: true, skipActiveCheck: true, skipIncludes: true});
            return {user: resp.user};
        } catch (e) {
            return {exception: CrossauthError.asCrossauthError(e)};
        }
    }

    readonly updateUserEndpoint  = {
        actions : {
            default: async ( event : RequestEvent, adminProxy? : AdminProxy ) =>  {
                const getUserResp = await this.getUserFromParam(event);
                if (getUserResp.exception || !getUserResp.user) {
                    return {
                        ok: false,
                        error: getUserResp.exception?.message ?? "Couldn't get user",
                        errors: getUserResp.exception?.messages ?? ["Couldn't get user"],
                        errorCode: getUserResp.exception?.code,
                        errorCodeName: getUserResp.exception?.codeName,
                    }
                }
                const resp = await this.updateUser(getUserResp.user, event, adminProxy);
                return resp;
            }
        },
        load: async ( event : RequestEvent, adminProxy? : AdminProxy ) : Promise<AdminUpdateUserPageData> => {
            if (!event.locals.user || (!SvelteKitServer.isAdminFn(event.locals.user) && !adminProxy?.skipAdminCheck)) this.sessionServer.error(event, 401);
            let allowedFactor2 = this.sessionServer.allowedFactor2 ??
                [{name: "none", friendlyName: "None"}];
            const getUserResp = await this.getUserFromParam(event);
            if (getUserResp.exception || !getUserResp.user) {
                return {
                    allowedFactor2,
                    editUser: getUserResp.user,
                    ...this.baseEndpoint(event),
                }
            }
            //this.sessionServer?.refreshLocals(event);
            return {
                allowedFactor2,
                editUser: getUserResp.user,
                ...this.baseEndpoint(event),
            };
        }
    };

    readonly changePasswordEndpoint = {
        actions : {
            default: async ( event : RequestEvent, adminProxy? : AdminProxy ) => {
                const getUserResp = await this.getUserFromParam(event);
                if (getUserResp.exception || !getUserResp.user) {
                    return {
                        ok: false,
                        error: getUserResp.exception?.message ?? "Couldn't get user",
                        errors: getUserResp.exception?.messages ?? ["Couldn't get user"],
                        errorCode: getUserResp.exception?.code,
                        errorCodeName: getUserResp.exception?.codeName,
                    }
                }
                const resp = await this.changePassword(getUserResp.user, event, adminProxy);
                return resp;
            }
        },
        load: async ( event : RequestEvent, adminProxy? : AdminProxy ) : Promise<AdminChangePasswordPageData> => {
            if (!event.locals.user || (!SvelteKitServer.isAdminFn(event.locals.user) && !adminProxy?.skipAdminCheck)) this.sessionServer.error(event, 401);
            const getUserResp = await this.getUserFromParam(event);
            if (getUserResp.exception || !getUserResp.user) {
                return {
                    editUser: getUserResp.user,
                    ...this.baseEndpoint(event),
                }
            }
            let data : {next? : string} = {};
            let next = event.url.searchParams.get("next");
            if (next) data.next = next;
            return {
                ...data,
                editUser: getUserResp.user,
                ...this.baseEndpoint(event),
            };
        },
    };

    readonly createUserEndpoint = {
        load: async (event : RequestEvent, adminProxy? : AdminProxy) : Promise<AdminCreateUserPageData> => {
            if (!event.locals.user || (!SvelteKitServer.isAdminFn(event.locals.user)) && !adminProxy?.skipAdminCheck) this.sessionServer.error(event, 401);
            let allowedFactor2 = this.sessionServer?.allowedFactor2 ??
                [{name: "none", friendlyName: "None"}];
            return {
                allowedFactor2,
                ...this.baseEndpoint(event),
            };
        },

        actions: {
            default: async ( event : RequestEvent, adminProxy? : AdminProxy ) => {
                const resp = await this.createUser(event, adminProxy);
                return resp;
            }        
        }
    };

    readonly deleteUserEndpoint  = {
        actions : {
            default: async ( event : RequestEvent, adminProxy? : AdminProxy ) => {
                const resp = await this.deleteUser(event, adminProxy);
                return resp;
            }
        },
        load: async ( event : RequestEvent, adminProxy? : AdminProxy ) : Promise<AdminDeleteUserPageData> => {
            const getUserResp = await this.getUserFromParam(event);
            if (getUserResp.exception || !getUserResp.user) {
                return {
                    error: "User doesn't exist",
                    errorCode: getUserResp.exception?.code,
                    errorCodeName: getUserResp.exception?.codeName,
                    ...this.baseEndpoint(event),
                }
            }
            return {
                username: getUserResp.user?.username,
                ...this.baseEndpoint(event),
            };
        },
    };
}
