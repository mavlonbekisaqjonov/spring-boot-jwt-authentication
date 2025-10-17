Endpoints:

    POST /auth/register
        requires: name email password (as parameters)
    
    POST /auth/login
        requires: email password (as parameters)
        returns: Authentication token in the header if login is succesfull

    POST /auth/logout
        requires: Authentication token (JWT) in the header

    POST /auth/forgot-password
        requires: email (as a parameter)
        printes in the console: ready URL where password should be replased (Sending By Email Was Not Possible Due To Email Configurations Required By Google)

    POST /auth/reset-password
        requires: resetToken newPassword (as parameters)

    POST /auth/refresh-token
        requires: RefreshToken in the header
        returns: Authentication token in the header

    GET /user/profile
        requires: Authentication token in the header (Only accessible by USERS and ADMINS)
        returns: user data

    GET /admin/profile
        requires: Authentication token in the header (Only accessible by ADMINS)
        returns: user data