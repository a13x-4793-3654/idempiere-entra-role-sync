CREATE SCHEMA adempiere;
CREATE TABLE adempiere.ad_user (
    ad_user_id numeric(10, 0) PRIMARY KEY,
    ad_client_id numeric(10, 0) NOT NULL,
    ad_org_id numeric(10, 0) NOT NULL,
    createdby numeric(10, 0) NOT NULL,
    updatedby numeric(10, 0) NOT NULL,
    name varchar(60) NOT NULL,
    isactive char(1) NOT NULL DEFAULT 'Y',
    islocked char(1) NOT NULL DEFAULT 'N',
    password varchar(60) DEFAULT 'fixture-only',
    authenticationtype varchar(3)
);
CREATE TABLE adempiere.ad_client (
    ad_client_id numeric(10, 0) PRIMARY KEY,
    ad_org_id numeric(10, 0) NOT NULL,
    createdby numeric(10, 0) NOT NULL,
    updatedby numeric(10, 0) NOT NULL,
    value varchar(40) NOT NULL,
    name varchar(60) NOT NULL,
    isactive char(1) NOT NULL DEFAULT 'Y',
    authenticationtype varchar(3) DEFAULT 'SSO'
);
CREATE TABLE adempiere.ad_role (
    ad_role_id numeric(10, 0) PRIMARY KEY,
    ad_client_id numeric(10, 0) NOT NULL,
    isactive char(1) NOT NULL DEFAULT 'Y',
    ismasterrole char(1) NOT NULL DEFAULT 'N',
    roletype varchar(3),
    isaccessallorgs char(1) NOT NULL DEFAULT 'N',
    isuseuserorgaccess char(1) NOT NULL DEFAULT 'N'
);
CREATE TABLE adempiere.ad_user_roles (
    ad_user_id numeric(10, 0) NOT NULL,
    ad_role_id numeric(10, 0) NOT NULL,
    ad_client_id numeric(10, 0) NOT NULL,
    isactive char(1) NOT NULL DEFAULT 'Y'
);
CREATE TABLE adempiere.ad_role_orgaccess (
    ad_role_id numeric(10, 0) NOT NULL,
    isactive char(1) NOT NULL DEFAULT 'Y'
);
CREATE TABLE adempiere.ad_user_orgaccess (
    ad_user_id numeric(10, 0) NOT NULL,
    isactive char(1) NOT NULL DEFAULT 'Y'
);
